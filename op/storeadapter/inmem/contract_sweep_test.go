package inmem_test

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
)

// refusingSweeps starts no sweep once the context has ended, and finishes one
// it started.
type refusingSweeps struct{ store.Store }

func (s refusingSweeps) AccessTokens() store.AccessTokenRegistry {
	return refusingAccessTokens{s.Store.AccessTokens().(revocableAccessTokens)}
}

func (s refusingSweeps) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	return refusingOpaqueAccessTokens{s.Store.OpaqueAccessTokens().(revocableOpaqueAccessTokens)}
}

func (s refusingSweeps) GrantRevocations() store.GrantRevocationStore {
	return refusingGrantRevocations{s.Store.GrantRevocations()}
}

// The revocable interfaces keep the deletion of a client visible through the
// wrappers.
type (
	revocableAccessTokens interface {
		store.AccessTokenRegistry
		store.RevokeByClient
	}
	revocableOpaqueAccessTokens interface {
		store.OpaqueAccessTokenStore
		store.RevokeByClient
	}
)

type refusingAccessTokens struct{ revocableAccessTokens }

func (r refusingAccessTokens) GC(ctx context.Context, cutoff time.Time) (int, error) {
	return refuseOnceEnded(ctx, cutoff, r.revocableAccessTokens.GC)
}

type refusingOpaqueAccessTokens struct{ revocableOpaqueAccessTokens }

func (r refusingOpaqueAccessTokens) GC(ctx context.Context, cutoff time.Time) (int, error) {
	return refuseOnceEnded(ctx, cutoff, r.revocableOpaqueAccessTokens.GC)
}

type refusingGrantRevocations struct{ store.GrantRevocationStore }

func (r refusingGrantRevocations) GC(ctx context.Context, cutoff time.Time) (int, error) {
	return refuseOnceEnded(ctx, cutoff, r.GrantRevocationStore.GC)
}

func refuseOnceEnded(
	ctx context.Context, cutoff time.Time, sweep func(context.Context, time.Time) (int, error),
) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return sweep(ctx, cutoff)
}

// TestContract_SweepsTheContextCannotCutShort: the contract asks for steps only
// of a delete that can end half way.
func TestContract_SweepsTheContextCannotCutShort(t *testing.T) {
	t.Parallel()

	base := newFactory(contract.Reference)
	contract.Run(t, func(t *testing.T) contract.Backend {
		t.Helper()
		b := base(t)
		b.Store = refusingSweeps{b.Store}
		return b
	})
}

// brokenSweep answers every GC of the access tokens with sweep.
type brokenSweep struct {
	store.Store
	sweep func(context.Context) (int, error)
}

func (s brokenSweep) AccessTokens() store.AccessTokenRegistry {
	return brokenAccessTokens{s.Store.AccessTokens().(revocableAccessTokens), s.sweep}
}

type brokenAccessTokens struct {
	revocableAccessTokens
	sweep func(context.Context) (int, error)
}

func (b brokenAccessTokens) GC(ctx context.Context, _ time.Time) (int, error) { return b.sweep(ctx) }

// TestContract_EndsForAGCThatNeverWorks: the contract raises the time it leaves
// a GC until one makes progress, and has to end for a GC that never does.
func TestContract_EndsForAGCThatNeverWorks(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, message string
		sweep         func(context.Context) (int, error)
	}{
		{"always fails", "sweep failed with time left: no such table", func(context.Context) (int, error) {
			return 0, errors.New("no such table")
		}},
		{"deletes nothing", "sweep deleted none of 1100 expired rows", func(context.Context) (int, error) {
			return 0, nil
		}},
		{"retries until the context ends", "neither finished nor kept a part of 1100 rows deleted", func(ctx context.Context) (int, error) {
			for ctx.Err() == nil {
				runtime.Gosched()
			}
			return 0, ctx.Err()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if os.Getenv(detectionChildEnv) == "" {
				assertChildFails(t, "AccessTokenRegistry/GCKeepsProgressWhenCutShort", tc.message)
				return
			}
			base := newFactory(contract.Reference)
			contract.Run(t, func(t *testing.T) contract.Backend {
				t.Helper()
				b := base(t)
				b.Store = brokenSweep{b.Store, tc.sweep}
				return b
			})
		})
	}
}
