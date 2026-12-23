package oidcsql

import (
	"context"
	databasesql "database/sql"
	"errors"
	"fmt"

	"github.com/libraz/go-oidc-provider/op/store"
)

type ratStore struct {
	parent *Store
	tx     *databasesql.Tx
}

func newRATStore(s *Store, tx *databasesql.Tx) *ratStore {
	return &ratStore{parent: s, tx: tx}
}

func (s *ratStore) runner() runner { return pickRunner(s.parent, s.tx) }

func (s *ratStore) Put(ctx context.Context, t *store.RegistrationAccessToken) error {
	_, err := s.runner().ExecContext(ctx, s.parent.queries.ratPut,
		t.ClientID, t.HashedValue, encodeNullableStrings(t.AllowedScopes), timeToInt64(t.CreatedAt))
	if err != nil {
		return wrapErr("rats.Put", err)
	}
	return nil
}

// rotate replaces previous with next in one conditional update, reporting
// [store.ErrConflict] when the stored token is no longer previous.
func (s *ratStore) rotate(ctx context.Context, previous, next *store.RegistrationAccessToken) error {
	n, err := execCount(ctx, s.runner(), "rats.rotate", s.parent.queries.ratRotate,
		next.HashedValue, encodeNullableStrings(next.AllowedScopes), timeToInt64(next.CreatedAt),
		previous.ClientID, previous.HashedValue)
	if err != nil || n > 0 {
		return err
	}
	// MySQL counts changed rather than matched rows, so a rotation onto the
	// token already stored also lands here.
	stored, err := s.GetByClientID(ctx, previous.ClientID)
	if err != nil {
		return err
	}
	if stored.HashedValue != previous.HashedValue {
		return store.ErrConflict
	}
	return nil
}

func (s *ratStore) GetByClientID(ctx context.Context, clientID string) (*store.RegistrationAccessToken, error) {
	var (
		t       store.RegistrationAccessToken
		scopes  []byte
		created int64
	)
	err := s.runner().QueryRowContext(ctx, s.parent.queries.ratGetByClientID, clientID).Scan(
		&t.ClientID, &t.HashedValue, &scopes, &created,
	)
	if errors.Is(err, databasesql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, wrapErr("rats.GetByClientID", err)
	}
	dec, err := decodeStrings(scopes)
	if err != nil {
		return nil, fmt.Errorf("oidcsql: rats.GetByClientID allowed scopes: %w", err)
	}
	t.AllowedScopes = dec
	t.CreatedAt = int64ToTime(created)
	return &t, nil
}

func (s *ratStore) Delete(ctx context.Context, clientID string) error {
	return execDeleteOne(ctx, s.runner(), "rats.Delete", s.parent.queries.ratDelete, clientID)
}
