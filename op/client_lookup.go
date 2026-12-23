package op

import (
	"context"
	"errors"
	"strconv"

	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/op/store"
)

// getExactClient is the only client lookup in this package that reaches the
// embedder's store. A database collation can ignore case or trailing spaces,
// so the record for another client_id is reported as [store.ErrNotFound],
// through an [otherClientError]. A nil record without an error is no client
// either, and an id no store can hold is none without asking.
func getExactClient(ctx context.Context, clients store.ClientStore, id string) (*store.Client, error) {
	if !identifier.Storable(id) {
		return nil, store.ErrNotFound
	}
	c, err := clients.GetClient(ctx, id)
	switch {
	case err != nil:
		return nil, err
	case c == nil:
		return nil, store.ErrNotFound
	case c.ID != id:
		return nil, &otherClientError{stored: c.ID}
	}
	return c, nil
}

// otherClientError reports a lookup the store answered with the record of the
// client named stored.
type otherClientError struct{ stored string }

func (e *otherClientError) Error() string {
	return "the store returned a client with a different ID"
}

func (e *otherClientError) Unwrap() error { return store.ErrNotFound }

// seedBlockedError explains why a seed cannot be stored when err is the
// lookup's [otherClientError], and is nil otherwise.
func seedBlockedError(err error) error {
	var other *otherClientError
	if !errors.As(err, &other) {
		return nil
	}
	return seedConflict("cannot be seeded, because the store answers its ID with the record of client " +
		strconv.Quote(other.stored) + ": use that ID in the seed if both are one client; " +
		"otherwise rename one of them, or make the store compare client IDs byte for byte")
}

// exactClientStore is a [store.ClientStore] read through [getExactClient].
type exactClientStore struct{ store.ClientStore }

func (s exactClientStore) GetClient(ctx context.Context, id string) (*store.Client, error) {
	return getExactClient(ctx, s.ClientStore, id)
}

// exactClientRegistry is a [store.ClientRegistry] read through
// [getExactClient].
type exactClientRegistry struct{ store.ClientRegistry }

func (s exactClientRegistry) GetClient(ctx context.Context, id string) (*store.Client, error) {
	return getExactClient(ctx, s.ClientRegistry, id)
}

// exactClientRegistryCAS keeps [store.ClientRegistryCAS] visible for a
// backend that has it.
type exactClientRegistryCAS struct{ store.ClientRegistryCAS }

func (s exactClientRegistryCAS) GetClient(ctx context.Context, id string) (*store.Client, error) {
	return getExactClient(ctx, s.ClientRegistryCAS, id)
}

// exactRegistry wraps registry without hiding or inventing its
// compare-and-swap.
func exactRegistry(registry store.ClientRegistry) store.ClientRegistry {
	if cas, ok := registry.(store.ClientRegistryCAS); ok {
		return exactClientRegistryCAS{cas}
	}
	return exactClientRegistry{registry}
}

// exactClientReconciler is a [store.StaticClientReconciler] read through
// [getExactClient].
type exactClientReconciler struct{ store.StaticClientReconciler }

func (s exactClientReconciler) GetClient(ctx context.Context, id string) (*store.Client, error) {
	return getExactClient(ctx, s.StaticClientReconciler, id)
}
