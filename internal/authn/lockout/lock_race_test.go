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
		if _, err := f.rival.RecordFailure(context.Background(), "alice"); err != nil {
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

// TestCounter_ResetRefusesLockedSubject pins that a success never lifts a
// lock in force: Reset reports it and leaves the record as it was.
func TestCounter_ResetRefusesLockedSubject(t *testing.T) {
	t.Parallel()
	f := newLockRaceFixture(t)
	f.fail(t, lockout.ThresholdShort)
	before := f.record(t)

	if err := f.counter.Reset(context.Background(), "alice"); !errors.Is(err, lockout.ErrLocked) {
		t.Fatalf("Reset while locked = %v, want ErrLocked", err)
	}
	if after := f.record(t); *after != *before {
		t.Errorf("record = %+v, want it intact: %+v", after, before)
	}
}

// TestCounter_ResetRefusesLockCommittedBeforeItsSwap covers the lock that
// lands after Reset read an unlocked record.
func TestCounter_ResetRefusesLockCommittedBeforeItsSwap(t *testing.T) {
	t.Parallel()
	f := newLockRaceFixture(t)
	f.fail(t, lockout.ThresholdShort-1)
	f.hooked.beforeSwap = func() { f.fail(t, 1) }

	if err := f.counter.ResetOnSuccess(context.Background(), "alice", testFactor); !errors.Is(err, errFactorLocked) {
		t.Fatalf("ResetOnSuccess losing to the lock = %v, want the factor's Locked sentinel", err)
	}
	if rec := f.record(t); rec.FailedCount != lockout.ThresholdShort || rec.LockedUntil.IsZero() {
		t.Errorf("record = %+v, want the committed lock intact", rec)
	}
}

// TestCounter_ResetKeepsFailureCommittedBeforeItsSwap pins the other lost
// race: no lock is in force, so the success stands, and the concurrent
// failure stays counted.
func TestCounter_ResetKeepsFailureCommittedBeforeItsSwap(t *testing.T) {
	t.Parallel()
	f := newLockRaceFixture(t)
	f.fail(t, 5)
	f.hooked.beforeSwap = func() { f.fail(t, 1) }

	if err := f.counter.Reset(context.Background(), "alice"); err != nil {
		t.Fatalf("Reset losing to a failure below the threshold = %v, want nil", err)
	}
	if rec := f.record(t); rec.FailedCount != 6 {
		t.Errorf("FailedCount = %d, want 6", rec.FailedCount)
	}
}
