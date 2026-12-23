package authorizeendpoint

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestRetryOnGrantConflict_ClientLeft pins that a retry nobody waits for ends
// as the cancellation of the request, not as a lost race.
func TestRetryOnGrantConflict_ClientLeft(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	attempts := 0
	_, err := retryOnGrantConflict(ctx, func() (struct{}, error) {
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
