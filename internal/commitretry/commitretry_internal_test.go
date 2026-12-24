package commitretry

import (
	"context"
	"errors"
	"testing"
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
