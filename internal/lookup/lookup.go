// Package lookup holds what a store returned to the identifier the OP asked
// for.
package lookup

import (
	"context"
	"errors"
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

// errForeign is the fault [Verify] reports. It does not wrap
// [store.ErrNotFound], so no caller takes it for an absence.
var errForeign = errors.New("lookup: the store returned the record of another key")

// Verify is for a caller whose "not found" permits something: a factor is
// skipped, a grant torn down, a user erased. There the record of another key,
// read with keyOf, is a store fault and nothing is done. A nil rec passes, it
// is no record.
func Verify[T any](rec *T, key string, keyOf func(*T) string) error {
	if rec != nil && keyOf(rec) != key {
		return errForeign
	}
	return nil
}

// Filter is [Exact] for a list a store returned for key: the records whose own
// key, read with keyOf, is key. The others, nil ones included, are not part of
// the result.
//
// Where an empty list permits something, use [Verify] on each record.
func Filter[T any](recs []*T, key string, keyOf func(*T) string) []*T {
	out := make([]*T, 0, len(recs))
	for _, rec := range recs {
		if rec != nil && keyOf(rec) == key {
			out = append(out, rec)
		}
	}
	return out
}
