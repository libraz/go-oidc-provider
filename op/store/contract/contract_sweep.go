package contract

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// expiredBacklog is more rows than one step of a sweep may take.
const expiredBacklog = 1100

// maxEndingCalls bounds the calls made with an [endingContext]. The last ones
// leave time for tens of thousands of looks, more than one step takes.
const maxEndingCalls = 80

// assertSweepKeepsProgress seeds expiredBacklog expired rows and ends the
// context of sweep a little later on each call, until one is cut short with a
// part of them deleted. When every call deletes nothing or everything, one step
// took more than it may; a step that takes effect as the context ends counts for
// nothing, whatever it returned. A store that ignores the context, or asks for
// its state once before it deletes, is not cut short and may delete everything
// at once.
func assertSweepKeepsProgress(t *testing.T, seed func(*testing.T), sweep func(context.Context) (int, error)) {
	t.Helper()
	seed(t)
	cut, fresh := false, true
	looks := int64(0)
	var last error
	for range maxEndingCalls {
		n, err := sweepUntilEnd(t, looks, fresh, sweep)
		cut = cut || looks > 0 && err != nil
		if n > 0 && n < expiredBacklog {
			assertSweepFinishes(t, n, sweep)
			return
		}
		if err == nil && n == expiredBacklog {
			if cut {
				t.Fatalf("no sweep that was cut short kept a part of %d rows deleted; delete them in steps of at most 1000", expiredBacklog)
			}
			return
		}
		// Everything is gone and no call was seen to delete a part of it.
		if fresh = err == nil || n == expiredBacklog; fresh {
			seed(t)
		}
		looks += 1 + looks/8
		last = err
	}
	t.Fatalf("%d sweeps, each with more time than the one before, neither finished nor kept a part of %d rows deleted; the last returned %v",
		maxEndingCalls, expiredBacklog, last)
}

// sweepUntilEnd runs sweep with a context that ends after looks looks, and fails
// a sweep that gave up with time left or deleted nothing of a fresh backlog.
func sweepUntilEnd(
	t *testing.T, looks int64, fresh bool, sweep func(context.Context) (int, error),
) (int, error) {
	t.Helper()
	ctx := newEndingContext(looks)
	defer ctx.cancel()
	n, err := sweep(ctx)
	if err != nil && ctx.Context.Err() == nil {
		t.Fatalf("sweep failed with time left: %v", err)
	}
	// Only right after seeding: a cancelled step that commits late can leave
	// nothing to a later call.
	if fresh && n == 0 && err == nil {
		t.Fatalf("sweep deleted none of %d expired rows and reported no error", expiredBacklog)
	}
	if n < 0 || n > expiredBacklog {
		t.Fatalf("sweep = %d, %v with %d expired rows", n, err, expiredBacklog)
	}
	return n, err
}

// assertSweepFinishes runs sweep after one that deleted n rows. It may find fewer
// than were left: a server can commit a cancelled step a little later still.
func assertSweepFinishes(t *testing.T, n int, sweep func(context.Context) (int, error)) {
	t.Helper()
	rest, err := sweep(context.Background())
	if err != nil || n+rest > expiredBacklog {
		t.Fatalf("a sweep deleted %d of %d rows and the next one %d, %v; want the rest", n, expiredBacklog, rest, err)
	}
}

func accessTokenGCCutShort(t *testing.T, f Factory) {
	b := f(t)
	registry := requireAccessTokens(t, b.Store)
	seed := func(t *testing.T) {
		t.Helper()
		for i := range expiredBacklog {
			rec := newAccessTokenRecord(b.Now(), fmt.Sprintf("at-past-%04d", i), "grant-1")
			rec.ExpiresAt = b.Now().Add(-time.Hour)
			if err := registry.Register(context.Background(), rec); err != nil {
				t.Fatalf("Register: %v", err)
			}
		}
	}
	assertSweepKeepsProgress(t, seed, func(ctx context.Context) (int, error) { return registry.GC(ctx, b.Now()) })
}

func opaqueATGCCutShort(t *testing.T, f Factory) {
	b := f(t)
	at := requireOpaqueAccessTokens(t, b.Store)
	seed := func(t *testing.T) {
		t.Helper()
		for i := range expiredBacklog {
			tok := newOpaqueAT(b.Now(), fmt.Sprintf("oat-past-%04d", i), "g")
			tok.ExpiresAt = b.Now().Add(-time.Hour)
			if err := at.Save(context.Background(), tok); err != nil {
				t.Fatalf("Save: %v", err)
			}
		}
	}
	assertSweepKeepsProgress(t, seed, func(ctx context.Context) (int, error) { return at.GC(ctx, b.Now()) })
}

// grantRevGCCutShort fills one kind of row at a time: the change from one to
// the other would pass for progress within either.
func grantRevGCCutShort(t *testing.T, f Factory) {
	b := f(t)
	gr := requireGrantRevocations(t, b.Store)
	expired := b.Now().Add(-time.Hour)
	for _, save := range []func(t *testing.T, i int){
		func(t *testing.T, i int) {
			t.Helper()
			seedGrantTombstones(t, gr, context.Background(), store.GrantTombstone{
				GrantID: fmt.Sprintf("grant-past-%04d", i), RevokedAt: expired.Add(-time.Hour), ExpiresAt: expired,
			})
		},
		func(t *testing.T, i int) {
			t.Helper()
			seedRevokedJTIs(t, gr, context.Background(), store.RevokedJTI{
				JTI: fmt.Sprintf("jti-past-%04d", i), GrantID: "grant-x", ExpiresAt: expired,
			})
		},
	} {
		seed := func(t *testing.T) {
			t.Helper()
			for i := range expiredBacklog {
				save(t, i)
			}
		}
		assertSweepKeepsProgress(t, seed, func(ctx context.Context) (int, error) { return gr.GC(ctx, b.Now()) })
	}
}
