package oidcsql

import (
	"context"
	databasesql "database/sql"
	"errors"

	"github.com/libraz/go-oidc-provider/internal/commitretry"
	"github.com/libraz/go-oidc-provider/op/store"
)

// execer is the write half of [runner]; a *databasesql.DB satisfies it
// as well, for the substores that never join a transaction.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (databasesql.Result, error)
}

// execCount runs a write and returns the number of rows it affected.
// The affected-row failure is reported under op+".RowsAffected".
func execCount(ctx context.Context, e execer, op, query string, args ...any) (int64, error) {
	res, err := e.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, wrapErr(op, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, wrapErr(op+".RowsAffected", err)
	}
	return n, nil
}

// execRerun is [execCount] for a write that stands alone. On a pool it runs the
// statement again when the engine aborted it for a lock conflict
// ([isRerunnable]); inside a transaction the abort took the whole transaction,
// which is the caller's to retry.
func execRerun(ctx context.Context, e execer, op, query string, args ...any) (int64, error) {
	attempts := lockConflictAttempts
	if _, ok := e.(txRunner); ok {
		attempts = 1
	}
	var n int64
	err := rerun(ctx, attempts, func() (err error) {
		n, err = execCount(ctx, e, op, query, args...)
		return err
	})
	return n, err
}

// rerun runs try up to attempts times while it fails with what [isRerunnable]
// accepts. Victims that start over at the same moment meet again, so each one
// waits a random time first; when ctx ends the wait, its error is returned.
func rerun(ctx context.Context, attempts int, try func() error) error {
	for n := 1; ; n++ {
		err := try()
		if !isRerunnable(err) || n >= attempts {
			return err
		}
		if gone := commitretry.Pause(ctx, n); gone != nil {
			return gone
		}
	}
}

// execDeleteOne runs a DELETE and reports [store.ErrNotFound] when it
// removed no row.
func execDeleteOne(ctx context.Context, e execer, op, query string, args ...any) error {
	n, err := execCount(ctx, e, op, query, args...)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// deleteLive deletes the row keyed by id but reports [store.ErrNotFound]
// when the record was already expired. The DELETE alone cannot tell a
// live row from an expired one awaiting collection, so find (the
// substore's expiry-aware lookup) runs first; the row is reclaimed
// either way.
func deleteLive(ctx context.Context, e execer, op, query, id string, find func() error) error {
	findErr := find()
	absent := errors.Is(findErr, store.ErrNotFound)
	if findErr != nil && !absent {
		return findErr
	}
	if err := execDeleteOne(ctx, e, op, query, id); err != nil {
		return err
	}
	if absent {
		return store.ErrNotFound
	}
	return nil
}
