package oidcdynamo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/libraz/go-oidc-provider/op/store"
)

// clientStore is the registered-client table. Clients never expire, so
// the table carries no TTL and no expiry is evaluated on read.
type clientStore struct {
	parent *Store
}

func (s *clientStore) GetClient(ctx context.Context, id string) (*store.Client, error) {
	c, _, err := s.load(ctx, id)
	return c, err
}

// load reads one client and reports whether its JWKS carries the bytes it
// was registered with. An item without [attrJWKS] has only the document's
// re-encoded copy.
func (s *clientStore) load(ctx context.Context, id string) (*store.Client, bool, error) {
	found, err := s.parent.get(ctx, s.parent.names.clients, id)
	if err != nil {
		return nil, false, wrapErr("clients.GetClient", err)
	}
	var c store.Client
	if err := unmarshalDoc(found, &c); err != nil {
		return nil, false, err
	}
	// A nil json.RawMessage marshals to the four bytes "null" and
	// unmarshals back as those bytes rather than as nil. Left alone it
	// would make an unchanged client compare unequal to the one the
	// embedder declared, which surfaces as a spurious static-client
	// conflict at startup.
	if bytes.Equal(c.JWKs, []byte("null")) {
		c.JWKs = nil
	}
	exact, ok := found[attrJWKS].(*types.AttributeValueMemberB)
	if ok {
		c.JWKs = exact.Value
	}
	return &c, ok || c.JWKs == nil, nil
}

// RegisterClient implements [store.ClientRegistry]. The conditional
// write is what makes a duplicate registration fail rather than
// silently overwrite a live client's secret hash.
func (s *clientStore) RegisterClient(ctx context.Context, c *store.Client) error {
	if c == nil {
		return errors.New("oidcdynamo: nil client")
	}
	i, err := clientItem(c)
	if err != nil {
		return err
	}
	placed, err := s.parent.putIfAbsent(ctx, s.parent.names.clients, i)
	if err != nil {
		return wrapErr("clients.RegisterClient", err)
	}
	if !placed {
		return store.ErrAlreadyExists
	}
	return nil
}

// Register is the internal spelling used by the static-client
// reconciliation path.
func (s *clientStore) Register(ctx context.Context, c *store.Client) error {
	return s.RegisterClient(ctx, c)
}

// UpdateClient implements [store.ClientRegistry]. It refuses to create:
// an update against an absent client is a caller error, not an upsert.
func (s *clientStore) UpdateClient(ctx context.Context, c *store.Client) error {
	if c == nil {
		return errors.New("oidcdynamo: nil client")
	}
	i, err := clientItem(c)
	if err != nil {
		return err
	}
	_, err = s.parent.api.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:           aws.String(s.parent.names.clients),
		Item:                i,
		ConditionExpression: aws.String(presentKeyCondition),
	})
	if err != nil {
		if isConditionalCheckFailed(err) {
			return store.ErrNotFound
		}
		return wrapErr("clients.UpdateClient", err)
	}
	return nil
}

// CompareAndSwapClient implements [store.ClientRegistryCAS]: the client
// and its registration access token are replaced in one transaction whose
// token write requires the hash previous carries.
func (s *clientStore) CompareAndSwapClient(
	ctx context.Context, c *store.Client, previous, next *store.RegistrationAccessToken,
) error {
	if c == nil || previous == nil || next == nil || c.ID != previous.ClientID || c.ID != next.ClientID {
		return errors.New("oidcdynamo: client swap requires a client and two tokens of one client id")
	}
	entry, err := clientItem(c)
	if err != nil {
		return err
	}
	token, err := ratItem(next)
	if err != nil {
		return err
	}
	_, err = s.parent.api.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{Put: &types.Put{
				TableName:           aws.String(s.parent.names.clients),
				Item:                entry,
				ConditionExpression: aws.String(presentKeyCondition),
			}},
			{Put: &types.Put{
				TableName:                 aws.String(s.parent.names.rats),
				Item:                      token,
				ConditionExpression:       aws.String("#hash = :hash"),
				ExpressionAttributeNames:  map[string]string{"#hash": attrTokenHash},
				ExpressionAttributeValues: map[string]types.AttributeValue{":hash": avS(previous.HashedValue)},
			}},
		},
	})
	if err == nil {
		return nil
	}
	if !isTransactionCanceledByCondition(err) {
		return wrapErr("clients.CompareAndSwapClient", err)
	}
	if firstActionFailedCondition(err) {
		return store.ErrNotFound
	}
	if _, err := s.parent.ratsImpl.GetByClientID(ctx, c.ID); err != nil {
		return err
	}
	return store.ErrConflict
}

func (s *clientStore) DeleteClient(ctx context.Context, id string) error {
	existed, err := s.parent.deleteKey(ctx, s.parent.names.clients, id)
	if err != nil {
		return wrapErr("clients.DeleteClient", err)
	}
	if !existed {
		return store.ErrNotFound
	}
	return nil
}

// ReconcileStaticClients implements [store.StaticClientReconciler].
//
// The whole batch is validated and compared before anything is
// written, and the inserts are then issued as one TransactWriteItems.
// A client that differs from its stored equivalent aborts the batch
// with [store.ErrConflict] having written nothing, which is the
// atomicity the contract requires: a partially applied static-client
// set would leave the OP serving a mix of two configurations.
func (s *clientStore) ReconcileStaticClients(ctx context.Context, clients []*store.Client) error {
	err := s.reconcileOnce(ctx, clients)
	if !errors.Is(err, errReconcileRaced) {
		return err
	}
	// Another replica registered one of these ids between the comparison
	// and the commit; a second pass accepts it when it is equivalent.
	err = s.reconcileOnce(ctx, clients)
	if errors.Is(err, errReconcileRaced) {
		return store.ErrConflict
	}
	return err
}

// errReconcileRaced reports that the insert transaction lost to a
// concurrent registration of one of its ids.
var errReconcileRaced = errors.New("oidcdynamo: static client registered concurrently")

func (s *clientStore) reconcileOnce(ctx context.Context, clients []*store.Client) error {
	seen := make(map[string]struct{}, len(clients))
	var inserts []types.TransactWriteItem

	for _, desired := range clients {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := validateStaticClient(desired, seen); err != nil {
			return err
		}
		insert, err := s.staticClientInsert(ctx, desired)
		if err != nil {
			return err
		}
		if insert != nil {
			inserts = append(inserts, *insert)
		}
	}

	if len(inserts) == 0 {
		return nil
	}
	if len(inserts) > maxTransactionItems {
		return ErrTransactionTooLarge
	}
	_, err := s.parent.api.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: inserts,
	})
	if err != nil {
		if isTransactionCanceledByCondition(err) {
			return errReconcileRaced
		}
		return wrapErr("clients.ReconcileStaticClients", err)
	}
	return nil
}

// validateStaticClient rejects the declarations that cannot be
// reconciled at all: a nil entry, one claiming a non-static source, and
// a duplicate id within the same batch.
func validateStaticClient(desired *store.Client, seen map[string]struct{}) error {
	if desired == nil {
		return errors.New("oidcdynamo: nil static client")
	}
	if desired.Source != "" && desired.Source != store.ClientSourceStatic {
		return store.ErrConflict
	}
	if _, duplicate := seen[desired.ID]; duplicate {
		return store.ErrConflict
	}
	seen[desired.ID] = struct{}{}
	return nil
}

// staticClientInsert returns the transaction action that registers
// desired, or nil when an equivalent client is already stored. A stored
// client that differs reports [store.ErrConflict] so the caller aborts
// the whole batch before writing anything.
func (s *clientStore) staticClientInsert(
	ctx context.Context,
	desired *store.Client,
) (*types.TransactWriteItem, error) {
	existing, exact, err := s.load(ctx, desired.ID)
	switch {
	case err == nil:
		declared := *desired
		if !exact && len(declared.JWKs) > 0 {
			// Compare like with like: the item holds a document's encoding,
			// which escapes HTML or not depending on the release.
			for _, c := range []*store.Client{existing, &declared} {
				if c.JWKs, err = json.Marshal(c.JWKs); err != nil {
					return nil, fmt.Errorf("%w: %w", ErrInvalidDocument, err)
				}
			}
		}
		if !store.StaticClientEquivalent(existing, &declared) {
			return nil, store.ErrConflict
		}
		return nil, nil //nolint:nilnil // "already equivalent" is an absent action, not an error.
	case errors.Is(err, store.ErrNotFound):
	default:
		return nil, err
	}

	i, err := clientItem(desired)
	if err != nil {
		return nil, err
	}
	return &types.TransactWriteItem{
		Put: &types.Put{
			TableName:           aws.String(s.parent.names.clients),
			Item:                i,
			ConditionExpression: aws.String(absentKeyCondition),
		},
	}, nil
}

// attrJWKS holds a client's JWKS byte for byte. The document cannot: JSON
// encoding compacts and escapes an embedded message.
const attrJWKS = "jwks"

func clientItem(c *store.Client) (item, error) {
	if len(c.JWKs) == 0 {
		// An empty, non-nil message is not encodable.
		bare := *c
		bare.JWKs = nil
		return newItem(c.ID).doc(&bare)
	}
	i, err := newItem(c.ID).doc(c)
	if err != nil {
		return nil, err
	}
	i[attrJWKS] = avB(c.JWKs)
	return i, nil
}

var (
	_ store.ClientStore       = (*clientStore)(nil)
	_ store.ClientRegistry    = (*clientStore)(nil)
	_ store.ClientRegistryCAS = (*clientStore)(nil)
)
