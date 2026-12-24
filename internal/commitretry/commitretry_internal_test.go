package commitretry

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestRun_ClientLeft pins that a retry nobody waits for ends
// as the cancellation of the request, not as a lost race.
func TestRun_ClientLeft(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	attempts := 0
	_, err := Run(ctx, func() (struct{}, error) {
		attempts++
		cancel()
		return struct{}{}, store.ErrConflict
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1", attempts)
	}
}

// TestDelay pins that the waits grow, stay within their bounds and
// differ between requests, so transactions that collided do not start over at
// the same moment.
func TestDelay(t *testing.T) {
	t.Parallel()

	full := firstWait
	for attempt := 1; attempt < MaxAttempts; attempt++ {
		seen := map[time.Duration]bool{}
		for range 50 {
			d := delay(attempt)
			if d < full/2 || d > full {
				t.Fatalf("attempt %d waits %v, want %v to %v", attempt, d, full/2, full)
			}
			seen[d] = true
		}
		if len(seen) < 2 {
			t.Errorf("attempt %d always waits the same time", attempt)
		}
		full = min(2*full, longestWait)
	}
}

// TestRun_SlowAttempts pins that attempts which are slow to fail, as after a
// lock wait that ran out, do not add up: none begins after StartLimit. Quick
// ones all run, with their pauses in between.
func TestRun_SlowAttempts(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		takes time.Duration
		want  int
	}{
		{0, MaxAttempts},
		{time.Second, 3},
		{StartLimit, 1},
		{50 * time.Second, 1},
	} {
		synctest.Test(t, func(t *testing.T) {
			attempts, start := 0, time.Now()
			_, err := Run(t.Context(), func() (struct{}, error) {
				attempts++
				time.Sleep(tc.takes)
				return struct{}{}, store.ErrConflict
			})
			if !errors.Is(err, store.ErrConflict) {
				t.Errorf("attempts of %v: err = %v, want the conflict", tc.takes, err)
			}
			if attempts != tc.want {
				t.Errorf("attempts of %v: %d of them, want %d", tc.takes, attempts, tc.want)
			}
			const half, full = 237 * time.Millisecond, 475 * time.Millisecond
			if paused := time.Since(start); tc.takes == 0 && (paused < half || paused > full) {
				t.Errorf("the pauses took %v, want %v to %v", paused, half, full)
			}
		})
	}
}
