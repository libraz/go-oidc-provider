// Package patterns hosts small, behaviour-pinned helpers for store
// adapters. Every helper has a single, well-documented behavioural
// contract and is meant to be called verbatim rather than wrapped.
//
// # Audience
//
// The package is exported so adapter implementers (inmem, SQL, Redis,
// and any third-party backend) can reach it. It is NOT part of the
// public OP API: embedders do not call patterns helpers directly.
//
// # What is actually shared
//
// Two categories are shared by the in-tree adapters. Expiry:
// [IsExpiredInclusive] decides in every adapter whether a record is still
// live, [IsExpiredStrict] what a GC cutoff sweeps. And the hash-on-store
// contract: [Digest] is called from every adapter that persists an
// opaque bearer secret as text, [DigestBytes] from the SQL adapter for
// the opaque access-token table whose key column is binary, with
// [ConstantTimeKeyMatch] where the lookup is not an exact-key one.
//
// The rest of the package is offered to third-party adapters rather than
// relied on here, and the two paragraphs below say why for the cases
// where that is a decision rather than an accident.
//
// The not-found mappers are deliberately not used in-tree. Every
// in-tree lookup either labels a non-sentinel failure with the
// operation it came from ("users.ReadPasswordHash", "oidcredis: HGET
// op_metadata") — which a helper returning the error verbatim would
// erase — or answers absence as a plain false rather than as an error
// at all. Those are different obligations wearing a similar shape, and
// routing them through one helper would cost error attribution to
// remove a two-line errors.Is. An adapter with no such convention can
// still use them.
//
// [Paginate] is likewise not the in-tree pagination: the store contract
// pages by opaque cursor ([store.GrantClientPage.NextCursor]), and the
// adapters build a page as they scan rather than slicing one out of a
// fully materialised list. The helper is an integer-offset fallback for
// backends whose native paging has that shape.
//
// # Behavioural floors
//
// Every helper documents the exact wall-clock comparison or set
// semantics it implements. In particular, [IsExpiredInclusive] is the
// liveness check: a record is dead from its own expiry instant onwards,
// so every backend answers a lookup there alike. [IsExpiredStrict] is the
// GC check: a sweep leaves a record that expires exactly at its cutoff.
package patterns

import (
	"errors"
	"slices"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// IsExpiredStrict reports whether t is strictly before now. The zero
// time encodes "no expiry" and always reports as live.
//
// It selects what a GC pass may delete for a given cutoff. A lookup uses
// [IsExpiredInclusive] instead.
func IsExpiredStrict(t, now time.Time) bool {
	if t.IsZero() {
		return false
	}
	return t.Before(now)
}

// IsExpiredInclusive reports whether t is at or before now. The zero
// time encodes "no expiry" and always reports as live.
//
// Every adapter decides with it whether a record may still be read or
// redeemed. The bound is the one the endpoints apply to the records they
// read, and the one an engine evicting on a TTL applies on its own.
func IsExpiredInclusive(t, now time.Time) bool {
	if t.IsZero() {
		return false
	}
	return !t.After(now)
}

// MapSQLNotFound rewrites the supplied database/sql.ErrNoRows
// sentinel into [store.ErrNotFound]. The helper takes the sentinel
// as a parameter rather than importing database/sql so the patterns
// package stays driver-free (it lives in the main module while the
// SQL adapter is a sub-module). Callers pass database/sql.ErrNoRows
// from their own package.
//
// The helper returns nil when err is nil, [store.ErrNotFound] when err
// matches sqlNoRows via [errors.Is], and err unchanged for any other
// non-nil error.
func MapSQLNotFound(err, sqlNoRows error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sqlNoRows) {
		return store.ErrNotFound
	}
	return err
}

// MapRedisNotFound rewrites the supplied redis.Nil sentinel into
// [store.ErrNotFound]. Callers pass redis.Nil from the redis client
// package; the helper stays driver-free for the same reason
// [MapSQLNotFound] does.
func MapRedisNotFound(err, redisNil error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, redisNil) {
		return store.ErrNotFound
	}
	return err
}

// DedupBatch returns a fresh slice that preserves the first occurrence
// of each value in items, in order of first appearance.
//
// The helper is for a backend whose secondary index can hand back the
// same identifier twice. The in-tree Redis adapter is not one: its
// chooser-group index is a Redis SET, which cannot hold a duplicate
// member, so its lookup has nothing to dedup.
//
// items may be nil, in which case the helper returns nil. A non-nil
// empty input returns a non-nil empty result so callers can rely on
// (out != nil) to signal "intentionally empty" vs. "absent".
func DedupBatch[T comparable](items []T) []T {
	if items == nil {
		return nil
	}
	seen := make(map[T]struct{}, len(items))
	out := make([]T, 0, len(items))
	for _, v := range items {
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// Paginate returns the page of items starting at offset with at most
// pageSize entries and the next offset the caller should pass on the
// follow-up request. hasMore reports whether the input has further
// entries beyond the returned page.
//
// The helper is an integer-offset fallback for a backend whose native
// paging works that way. It is not what the in-tree adapters do: the
// store contract pages by opaque cursor, and inmem / SQL build each
// page as they scan rather than slicing one out of a list they
// materialised in full. The helper is generically typed so it works
// against any record type without per-store ceremony.
//
// The returned page is a fresh slice, not a window onto items, so a
// caller that sorts or rewrites a page cannot reach back into the
// input — matching [DedupBatch], whose result is likewise independent.
//
// pageSize <= 0 collapses to "return everything from offset onward",
// which keeps the API ergonomic for tests that want a single page.
// offset < 0 is clamped to 0 so a buggy caller does not panic on a
// negative slice index. offset >= len(items) returns an empty page
// and hasMore=false.
func Paginate[T any](items []T, offset, pageSize int) (page []T, nextOffset int, hasMore bool) {
	if offset < 0 {
		offset = 0
	}
	if offset >= len(items) {
		return nil, len(items), false
	}
	end := len(items)
	if pageSize > 0 && offset+pageSize < end {
		end = offset + pageSize
	}
	page = slices.Clone(items[offset:end])
	nextOffset = end
	hasMore = end < len(items)
	return page, nextOffset, hasMore
}
