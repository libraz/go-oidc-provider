// Package lookup reads a stored record by an identifier a client or a browser
// chose.
package lookup

import (
	"context"
	"fmt"

	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/op/store"
)

// ErrOtherRecord is the [store.ErrNotFound] of a lookup the store answered with
// the record of another identifier. Whether it holds one under id is unknown.
var ErrOtherRecord = fmt.Errorf("the store answered with the record of another identifier: %w", store.ErrNotFound)

// Exact returns the record find has under id, or [store.ErrNotFound]. A
// database collation can ignore case or trailing spaces, so a record whose own
// identifier, read with idOf, is another one is [ErrOtherRecord]. A nil record
// without an error is not found either, nor is an id no store can hold, which
// find is not asked for. Any other error of find is returned as it is.
func Exact[T any](ctx context.Context, id string, find func(context.Context, string) (*T, error), idOf func(*T) string) (*T, error) {
	if !identifier.Storable(id) {
		return nil, store.ErrNotFound
	}
	rec, err := find(ctx, id)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, store.ErrNotFound
	}
	if idOf(rec) != id {
		return nil, ErrOtherRecord
	}
	return rec, nil
}
