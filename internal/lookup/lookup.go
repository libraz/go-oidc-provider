// Package lookup reads a stored record by an identifier a client or a browser
// chose.
package lookup

import (
	"context"

	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Exact returns the record find has under id, or [store.ErrNotFound]. A
// database collation can ignore case or trailing spaces, so a record whose own
// identifier, read with idOf, is another one is not found. Neither is a nil
// record without an error, nor an id no store can hold, which find is not
// asked for. Any other error of find is returned as it is.
func Exact[T any](ctx context.Context, id string, find func(context.Context, string) (*T, error), idOf func(*T) string) (*T, error) {
	if !identifier.Storable(id) {
		return nil, store.ErrNotFound
	}
	rec, err := find(ctx, id)
	if err != nil {
		return nil, err
	}
	if rec == nil || idOf(rec) != id {
		return nil, store.ErrNotFound
	}
	return rec, nil
}
