package lockout_test

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// trackedLockouts reports a write no shutdown would wait for.
type trackedLockouts struct {
	store.AuthnLockoutStore
	t       *testing.T
	tracker *timex.Detached
	writes  int
}

func (s *trackedLockouts) CompareAndSwap(ctx context.Context, expected uint64, next *store.AuthnLockoutRecord) (bool, error) {
	s.writes++
	ended, cancel := context.WithCancel(s.t.Context())
	cancel()
	if s.tracker.Wait(ended) == nil {
		s.t.Error("a shutdown would not wait for the counter write")
	}
	if _, limited := ctx.Deadline(); !limited {
		s.t.Error("the counter write has no limit")
	}
	return s.AuthnLockoutStore.CompareAndSwap(ctx, expected, next)
}

// TestAttempt_ShutdownWaitsForTheWrite counts an attempt and returns it: both
// writes are waited for while they run, and nothing is once they are done.
func TestAttempt_ShutdownWaitsForTheWrite(t *testing.T) {
	t.Parallel()

	var tracker timex.Detached
	locks := &trackedLockouts{AuthnLockoutStore: inmem.New().AuthnLockouts(), t: t, tracker: &tracker}
	counter, err := lockout.New(locks, &fakeClock{t: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	ctx := tracker.Track(t.Context())
	attempt, err := counter.Reserve(ctx, "alice")
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	attempt.Cancel(ctx)
	if locks.writes != 2 {
		t.Errorf("counter writes = %d, want 2", locks.writes)
	}
	if err := tracker.Wait(t.Context()); err != nil {
		t.Errorf("Wait after both writes = %v", err)
	}
}
