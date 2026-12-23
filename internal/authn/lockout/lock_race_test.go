package lockout_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// swapHookStore runs beforeSwap once, ahead of the next compare-and-swap,
// so a concurrent writer commits between a caller's read and its swap.
type swapHookStore struct {
	store.AuthnLockoutStore
	beforeSwap func()
}

func (s *swapHookStore) CompareAndSwap(ctx context.Context, expected uint64, next *store.AuthnLockoutRecord) (bool, error) {
	if hook := s.beforeSwap; hook != nil {
		s.beforeSwap = nil
		hook()
	}
	return s.AuthnLockoutStore.CompareAndSwap(ctx, expected, next)
}

// lockRaceFixture is a counter under test and a rival counter that writes
// the same rows without passing through the hook.
type lockRaceFixture struct {
	hooked  *swapHookStore
	counter *lockout.Counter
	rival   *lockout.Counter
}

func newLockRaceFixture(t *testing.T) *lockRaceFixture {
	t.Helper()
	clock := &fakeClock{t: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
	base := inmem.New(inmem.WithClock(clock)).AuthnLockouts()
	hooked := &swapHookStore{AuthnLockoutStore: base}
	counter, err := lockout.New(hooked, clock)
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	rival, err := lockout.New(base, clock)
	if err != nil {
		t.Fatalf("lockout.New rival: %v", err)
	}
	return &lockRaceFixture{hooked: hooked, counter: counter, rival: rival}
}

func (f *lockRaceFixture) fail(t *testing.T, n int) {
	t.Helper()
	for i := range n {
		if _, err := recordFailure(context.Background(), f.rival, "alice"); err != nil {
			t.Errorf("RecordFailure %d: %v", i+1, err)
		}
	}
}

func (f *lockRaceFixture) record(t *testing.T) *store.AuthnLockoutRecord {
	t.Helper()
	rec, err := f.hooked.Get(context.Background(), "alice")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	return rec
}

func (f *lockRaceFixture) reserve(t *testing.T) *lockout.Attempt {
	t.Helper()
	a, err := f.counter.Reserve(context.Background(), "alice")
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	return a
}

// TestAttempt_SuccessRefusedUnderAnotherLock pins that a success never
// lifts a lock another attempt engaged while it ran: it is refused and the
// record stays as it was.
func TestAttempt_SuccessRefusedUnderAnotherLock(t *testing.T) {
	t.Parallel()
	for name, settle := range map[string]func(*lockout.Attempt) error{
		"Succeed": func(a *lockout.Attempt) error { return a.Succeed(context.Background()) },
		"Release": func(a *lockout.Attempt) error { return a.Release(context.Background()) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newLockRaceFixture(t)
			a := f.reserve(t)
			f.fail(t, lockout.ThresholdShort-1)
			before := f.record(t)

			if err := settle(a); !errors.Is(err, lockout.ErrLocked) {
				t.Fatalf("%s under another lock = %v, want ErrLocked", name, err)
			}
			a.Cancel(context.Background())
			if after := f.record(t); *after != *before {
				t.Errorf("record = %+v, want it intact: %+v", after, before)
			}
		})
	}
}

// TestAttempt_SuccessRefusesLockCommittedBeforeItsSwap covers the lock that
// lands after Succeed read an unlocked record.
func TestAttempt_SuccessRefusesLockCommittedBeforeItsSwap(t *testing.T) {
	t.Parallel()
	f := newLockRaceFixture(t)
	f.fail(t, lockout.ThresholdShort-2)
	a := f.reserve(t)
	f.hooked.beforeSwap = func() { f.fail(t, 1) }

	if err := a.Accept(context.Background(), testFactor); !errors.Is(err, errFactorLocked) {
		t.Fatalf("Accept losing to the lock = %v, want the factor's Locked sentinel", err)
	}
	if rec := f.record(t); rec.FailedCount != lockout.ThresholdShort || rec.LockedUntil.IsZero() {
		t.Errorf("record = %+v, want the committed lock intact", rec)
	}
}

// TestAttempt_SuccessKeepsFailureCommittedBeforeItsSwap pins the other lost
// race: no lock is in force, so the success stands, and only its own
// reservation comes off the count.
func TestAttempt_SuccessKeepsFailureCommittedBeforeItsSwap(t *testing.T) {
	t.Parallel()
	f := newLockRaceFixture(t)
	f.fail(t, 5)
	a := f.reserve(t)
	f.hooked.beforeSwap = func() { f.fail(t, 1) }

	if err := a.Succeed(context.Background()); err != nil {
		t.Fatalf("Succeed losing to a failure below the threshold = %v, want nil", err)
	}
	if rec := f.record(t); rec.FailedCount != 6 {
		t.Errorf("FailedCount = %d, want 6", rec.FailedCount)
	}
}
