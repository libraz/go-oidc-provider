package lockout_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestReserve_BoundsOverlappingAttempts confirms no more than the
// threshold are admitted when every attempt starts before any is settled.
func TestReserve_BoundsOverlappingAttempts(t *testing.T) {
	t.Parallel()
	c, _ := newFixture(t)
	const submitted = 3 * lockout.ThresholdShort
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		admitted int
	)
	for range submitted {
		wg.Go(func() {
			_, err := c.Reserve(context.Background(), "alice")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				admitted++
			case !errors.Is(err, lockout.ErrLocked):
				t.Errorf("Reserve: %v", err)
			}
		})
	}
	wg.Wait()
	if admitted != lockout.ThresholdShort {
		t.Errorf("admitted %d of %d overlapping attempts, want %d", admitted, submitted, lockout.ThresholdShort)
	}
}

// TestAttempt_LastSlot settles the attempt that reached the threshold. Only
// a wrong guess leaves the lock standing and reports it.
func TestAttempt_LastSlot(t *testing.T) {
	t.Parallel()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, tc := range map[string]struct {
		settle func(*lockout.Attempt) error
		count  int
		locked bool
		events int
	}{
		"wrong guess": {
			settle: func(a *lockout.Attempt) error {
				a.Fail(context.Background())
				a.Cancel(context.Background())
				return nil
			},
			count: lockout.ThresholdShort, locked: true, events: 1,
		},
		"success that clears the count": {
			settle: func(a *lockout.Attempt) error { return a.Succeed(context.Background()) },
		},
		"success that keeps the count": {
			settle: func(a *lockout.Attempt) error { return a.Release(context.Background()) },
			count:  lockout.ThresholdShort - 1,
		},
		"no verdict": {
			settle: func(a *lockout.Attempt) error { a.Cancel(context.Background()); return nil },
			count:  lockout.ThresholdShort - 1,
		},
		"no verdict, request gone": {
			settle: func(a *lockout.Attempt) error { a.Cancel(canceled); return nil },
			count:  lockout.ThresholdShort - 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			clock := &fakeClock{t: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
			c, st := newSeededCounter(t, clock, &store.AuthnLockoutRecord{
				Subject: "alice", FailedCount: lockout.ThresholdShort - 1, FirstFailureAt: clock.Now(),
			})
			em := &recordingEmitter{}
			c = c.WithEmitter(em)

			a, err := c.Reserve(ctx, "alice")
			if err != nil {
				t.Fatalf("Reserve: %v", err)
			}
			if _, err := c.Reserve(ctx, "alice"); !errors.Is(err, lockout.ErrLocked) {
				t.Errorf("Reserve past the last slot = %v, want ErrLocked", err)
			}
			if err := tc.settle(a); err != nil {
				t.Fatalf("settle: %v", err)
			}
			rec, err := st.Get(ctx, "alice")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if rec.FailedCount != tc.count || rec.LockedUntil.IsZero() == tc.locked {
				t.Errorf("record = %+v, want count %d, locked %t", rec, tc.count, tc.locked)
			}
			if (rec.FailedCount == 0) != rec.FirstFailureAt.IsZero() {
				t.Errorf("record = %+v, want a window exactly while failures are counted", rec)
			}
			if got := len(em.snapshot()); got != tc.events {
				t.Errorf("audit events = %d, want %d", got, tc.events)
			}
		})
	}
}

// TestAttempt_ReturnedReservationOpensNoWindow confirms the count window
// starts at the first failure, not at an attempt that was returned before it.
func TestAttempt_ReturnedReservationOpensNoWindow(t *testing.T) {
	t.Parallel()
	for name, settle := range map[string]func(*lockout.Attempt) error{
		"success that keeps the count": func(a *lockout.Attempt) error { return a.Release(context.Background()) },
		"no verdict":                   func(a *lockout.Attempt) error { a.Cancel(context.Background()); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			start := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
			clock := &fakeClock{t: start}
			c, st := newSeededCounter(t, clock, &store.AuthnLockoutRecord{Subject: "alice"})

			returned, err := c.Reserve(ctx, "alice")
			if err != nil {
				t.Fatalf("Reserve: %v", err)
			}
			if err := settle(returned); err != nil {
				t.Fatalf("settle: %v", err)
			}
			// Two failures two hours apart, on either side of the point 24
			// hours after the returned attempt.
			for _, at := range []time.Duration{23 * time.Hour, 25 * time.Hour} {
				clock.t = start.Add(at)
				failed, err := c.Reserve(ctx, "alice")
				if err != nil {
					t.Fatalf("Reserve at %s: %v", at, err)
				}
				failed.Fail(ctx)
			}
			rec, err := st.Get(ctx, "alice")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if rec.FailedCount != 2 {
				t.Errorf("FailedCount = %d, want both failures", rec.FailedCount)
			}
		})
	}
}
