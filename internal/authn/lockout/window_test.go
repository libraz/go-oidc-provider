package lockout_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

func mustReserve(t *testing.T, c *lockout.Counter) *lockout.Attempt {
	t.Helper()
	a, err := c.Reserve(context.Background(), "alice")
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	return a
}

// secondStore keeps times to the second, as a DATETIME column does.
type secondStore struct{ store.AuthnLockoutStore }

func (s secondStore) CompareAndSwap(ctx context.Context, expected uint64, next *store.AuthnLockoutRecord) (bool, error) {
	kept := *next
	kept.FirstFailureAt = next.FirstFailureAt.Round(time.Second)
	kept.LockedUntil = next.LockedUntil.Round(time.Second)
	return s.AuthnLockoutStore.CompareAndSwap(ctx, expected, &kept)
}

// TestAttempt_RefundLeavesLaterWindowAlone pins that an attempt whose window
// a success or the passage of time has closed returns nothing to the next one.
func TestAttempt_RefundLeavesLaterWindowAlone(t *testing.T) {
	t.Parallel()

	const held = 10
	ctx := context.Background()
	for closeName, closeWindow := range map[string]func(*testing.T, *lockout.Counter, *fakeClock){
		"success, same instant": func(t *testing.T, c *lockout.Counter, _ *fakeClock) {
			t.Helper()
			if err := mustReserve(t, c).Succeed(ctx); err != nil {
				t.Fatalf("Succeed: %v", err)
			}
		},
		"window ran out": func(_ *testing.T, _ *lockout.Counter, clock *fakeClock) {
			clock.advance(lockout.CounterWindow + time.Second)
		},
	} {
		for settleName, settle := range map[string]func(*lockout.Attempt) error{
			"cancel":  func(a *lockout.Attempt) error { a.Cancel(ctx); return nil },
			"release": func(a *lockout.Attempt) error { return a.Release(ctx) },
		} {
			t.Run(closeName+"/"+settleName, func(t *testing.T) {
				t.Parallel()
				clock := &fakeClock{t: time.Date(2026, 4, 27, 12, 0, 0, 700_000_000, time.UTC)}
				c, err := lockout.New(secondStore{inmem.New(inmem.WithClock(clock)).AuthnLockouts()}, clock)
				if err != nil {
					t.Fatalf("lockout.New: %v", err)
				}
				stale := make([]*lockout.Attempt, 0, held)
				for range held {
					stale = append(stale, mustReserve(t, c))
				}
				closeWindow(t, c, clock)
				for range held {
					mustReserve(t, c).Fail(ctx)
				}
				current := mustReserve(t, c)
				for _, a := range stale {
					if err := settle(a); err != nil {
						t.Fatalf("settle: %v", err)
					}
				}
				current.Cancel(ctx)
				st, err := c.Status(ctx, "alice")
				if err != nil || st.Remaining != lockout.ThresholdShort-held {
					t.Errorf("Status = %+v, %v; want %d failures still counted", st, err, held)
				}
			})
		}
	}
}

// TestAttempt_OnlySuccessMovesTheWindowAhead bounds how far a window can open
// ahead of the clock: a second per success, and nothing per returned attempt.
func TestAttempt_OnlySuccessMovesTheWindowAhead(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now}
	st := inmem.New(inmem.WithClock(clock)).AuthnLockouts()
	c, err := lockout.New(st, clock)
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	opensAt := func(want time.Time) {
		t.Helper()
		a := mustReserve(t, c)
		rec, err := st.Get(ctx, "alice")
		if err != nil || !rec.FirstFailureAt.Equal(want) {
			t.Errorf("window = %+v, %v; want it opened at %v", rec, err, want)
		}
		a.Cancel(ctx)
	}
	for range 100 {
		mustReserve(t, c).Cancel(ctx)
	}
	opensAt(now)
	for i := range 3 {
		if err := mustReserve(t, c).Succeed(ctx); err != nil {
			t.Fatalf("Succeed: %v", err)
		}
		opensAt(now.Add(time.Duration(i+1) * time.Second))
	}
	clock.advance(time.Minute)
	opensAt(now.Add(time.Minute))
}

// hangUpStore cancels the request while a swap is being written, and like a
// database driver fails a write whose context is done.
type hangUpStore struct {
	store.AuthnLockoutStore
	hangUp context.CancelFunc
}

func (s *hangUpStore) CompareAndSwap(ctx context.Context, expected uint64, next *store.AuthnLockoutRecord) (bool, error) {
	ok, err := s.AuthnLockoutStore.CompareAndSwap(ctx, expected, next)
	if s.hangUp != nil {
		s.hangUp()
	}
	if err == nil && ctx.Err() != nil {
		return false, ctx.Err()
	}
	return ok, err
}

// TestReserve_HangUpDuringSwapStillSettles pins that a client gone while the
// last slot is written leaves a lock only for a wrong guess, and that lock is
// reported.
func TestReserve_HangUpDuringSwapStillSettles(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		settle func(context.Context, *lockout.Attempt)
		want   error
		events int
	}{
		"no verdict":  {settle: func(ctx context.Context, a *lockout.Attempt) { a.Cancel(ctx) }},
		"wrong guess": {settle: func(ctx context.Context, a *lockout.Attempt) { a.Fail(ctx) }, want: lockout.ErrLocked, events: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := &fakeClock{t: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
			st := &hangUpStore{AuthnLockoutStore: inmem.New(inmem.WithClock(clock)).AuthnLockouts()}
			c, err := lockout.New(st, clock)
			if err != nil {
				t.Fatalf("lockout.New: %v", err)
			}
			em := &recordingEmitter{}
			c = c.WithEmitter(em)
			for range lockout.ThresholdShort - 1 {
				mustReserve(t, c).Fail(context.Background())
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st.hangUp = cancel
			a, err := c.Reserve(ctx, "alice")
			if err != nil {
				t.Fatalf("Reserve: %v", err)
			}
			tc.settle(ctx, a)
			if err := c.GuardBegin(context.Background(), "alice"); !errors.Is(err, tc.want) {
				t.Errorf("GuardBegin = %v, want %v", err, tc.want)
			}
			if got := len(em.snapshot()); got != tc.events {
				t.Errorf("audit events = %d, want %d", got, tc.events)
			}
		})
	}
}

// anchorlessStore keeps the count but not the time of the first failure.
type anchorlessStore struct{ store.AuthnLockoutStore }

func (s anchorlessStore) CompareAndSwap(ctx context.Context, expected uint64, next *store.AuthnLockoutRecord) (bool, error) {
	kept := *next
	kept.FirstFailureAt = time.Time{}
	return s.AuthnLockoutStore.CompareAndSwap(ctx, expected, &kept)
}

// minuteStore cuts the time of the first failure to the minute.
type minuteStore struct{ store.AuthnLockoutStore }

func (s minuteStore) CompareAndSwap(ctx context.Context, expected uint64, next *store.AuthnLockoutRecord) (bool, error) {
	kept := *next
	kept.FirstFailureAt = next.FirstFailureAt.Truncate(time.Minute)
	return s.AuthnLockoutStore.CompareAndSwap(ctx, expected, &kept)
}

// TestCounter_CountWithoutAnchorStillLocks pins that a count read back without
// its window anchor is kept, so the threshold is still reached.
func TestCounter_CountWithoutAnchorStillLocks(t *testing.T) {
	t.Parallel()

	clock := &fakeClock{t: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
	c, err := lockout.New(anchorlessStore{inmem.New(inmem.WithClock(clock)).AuthnLockouts()}, clock)
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	for range lockout.ThresholdShort {
		mustReserve(t, c).Fail(context.Background())
	}
	if _, err := c.Reserve(context.Background(), "alice"); !errors.Is(err, lockout.ErrLocked) {
		t.Fatalf("Reserve after %d failures = %v; want ErrLocked", lockout.ThresholdShort, err)
	}
}

// outrunStore reports the next swap lost once outrun is set.
type outrunStore struct {
	store.AuthnLockoutStore
	outrun bool
}

func (s *outrunStore) CompareAndSwap(ctx context.Context, expected uint64, next *store.AuthnLockoutRecord) (bool, error) {
	if s.outrun {
		s.outrun = false
		return false, nil
	}
	return s.AuthnLockoutStore.CompareAndSwap(ctx, expected, next)
}

// TestAttempt_RefundWithoutExactAnchor pins that a store that drops or cuts the
// anchor still gets every reservation back that was not a wrong guess. With one slot left,
// each attempt engages the lock and has to lift it again.
func TestAttempt_RefundWithoutExactAnchor(t *testing.T) {
	t.Parallel()

	const attempts = lockout.ThresholdShort + 10
	ctx := context.Background()
	for name, settle := range map[string]func(*lockout.Attempt, *outrunStore) error{
		"success that keeps the count": func(a *lockout.Attempt, _ *outrunStore) error { return a.Release(ctx) },
		"success after a lost swap": func(a *lockout.Attempt, s *outrunStore) error {
			s.outrun = true
			return a.Succeed(ctx)
		},
		"cancelled": func(a *lockout.Attempt, _ *outrunStore) error { a.Cancel(ctx); return nil },
	} {
		for _, failed := range []int{0, lockout.ThresholdShort - 1} {
			for _, dropped := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%d failures before/dropped=%v", name, failed, dropped), func(t *testing.T) {
					t.Parallel()
					clock := &fakeClock{t: time.Date(2026, 4, 27, 12, 0, 30, 0, time.UTC)}
					var inner store.AuthnLockoutStore = minuteStore{inmem.New(inmem.WithClock(clock)).AuthnLockouts()}
					if dropped {
						inner = anchorlessStore{inner}
					}
					st := &outrunStore{AuthnLockoutStore: inner}
					c, err := lockout.New(st, clock)
					if err != nil {
						t.Fatalf("lockout.New: %v", err)
					}
					for range failed {
						mustReserve(t, c).Fail(ctx)
					}
					for i := range attempts {
						if err := settle(mustReserve(t, c), st); err != nil {
							t.Fatalf("settle %d: %v", i+1, err)
						}
						got, err := c.Status(ctx, "alice")
						if err != nil || got.Remaining != lockout.ThresholdShort-failed {
							t.Fatalf("Status after %d = %+v, %v; want %d failures counted", i+1, got, err, failed)
						}
					}
				})
			}
		}
	}
}
