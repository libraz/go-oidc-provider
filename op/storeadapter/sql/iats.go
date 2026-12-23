package oidcsql

import (
	"context"
	databasesql "database/sql"
	"errors"

	"github.com/libraz/go-oidc-provider/op/store"
)

type iatStore struct {
	parent *Store
	tx     *databasesql.Tx
}

func newIATStore(s *Store, tx *databasesql.Tx) *iatStore {
	return &iatStore{parent: s, tx: tx}
}

func (s *iatStore) runner() runner { return pickRunner(s.parent, s.tx) }

func (s *iatStore) Put(ctx context.Context, t *store.InitialAccessToken) error {
	_, err := s.runner().ExecContext(ctx, s.parent.queries.iatPut,
		t.ID, t.HashedValue, t.MaxUses, t.Uses,
		encodeStrings(t.AllowedScopes), t.Tag,
		timeToInt64(t.ExpiresAt), timeToInt64(t.CreatedAt))
	if err != nil {
		if isDuplicate(err) {
			return store.ErrAlreadyExists
		}
		return wrapErr("iats.Put", err)
	}
	return nil
}

func (s *iatStore) GetByHash(ctx context.Context, hash string) (*store.InitialAccessToken, error) {
	var (
		t       store.InitialAccessToken
		scopes  []byte
		expires int64
		created int64
	)
	err := s.runner().QueryRowContext(ctx, s.parent.queries.iatGetByHash, hash).Scan(
		&t.ID, &t.HashedValue, &t.MaxUses, &t.Uses,
		&scopes, &t.Tag, &expires, &created,
	)
	if errors.Is(err, databasesql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, wrapErr("iats.GetByHash", err)
	}
	dec, err := decodeStrings(scopes)
	if err != nil {
		return nil, err
	}
	t.AllowedScopes = dec
	t.ExpiresAt = int64ToTime(expires)
	t.CreatedAt = int64ToTime(created)
	return &t, nil
}

// IncrementUses counts a use with one conditional UPDATE, so concurrent
// callers queue on the row and none is refused while uses remain. The read
// shares the transaction and reports the count this call reached.
func (s *iatStore) IncrementUses(ctx context.Context, id string) (int, error) {
	var uses int
	err := s.parent.inInternalTx(ctx, "iats.IncrementUses", func(tx *internalTx) error {
		res, err := tx.ExecContext(ctx, s.parent.queries.iatIncrementUses, id)
		if err != nil {
			return wrapErr("iats.IncrementUses.update", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return wrapErr("iats.IncrementUses.RowsAffected", err)
		}
		err = tx.QueryRowContext(ctx, s.parent.queries.iatUses, id).Scan(&uses)
		if errors.Is(err, databasesql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return wrapErr("iats.IncrementUses.read", err)
		}
		if n == 0 {
			return store.ErrConflict
		}
		return nil
	})
	return uses, err
}

func (s *iatStore) Delete(ctx context.Context, id string) error {
	return execDeleteOne(ctx, s.runner(), "iats.Delete", s.parent.queries.iatDelete, id)
}
