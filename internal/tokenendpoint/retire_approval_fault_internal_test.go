package tokenendpoint

import (
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestRetireApproval_LogsAFailedConsume refuses an approval whose subject is
// gone. When it cannot be used up, the subject's return makes it redeemable
// again, and the log says so.
func TestRetireApproval_LogsAFailedConsume(t *testing.T) {
	t.Parallel()
	quiet := []error{store.ErrNotFound, store.ErrAlreadyConsumed, store.ErrConflict}
	t.Run("ciba", func(t *testing.T) {
		t.Parallel()
		expectDroppedWriteLine(t, string(auditevent.StageCIBARequestRedeem), "request-1", quiet, func(ctx context.Context, d Deps) {
			retireDeprovisionedCIBARequest(ctx, d, "client-1", "user-1", "request-1")
		})
	})
	t.Run("device", func(t *testing.T) {
		t.Parallel()
		expectDroppedWriteLine(t, string(auditevent.StageDeviceCodeRedeem), "device-1", quiet, func(ctx context.Context, d Deps) {
			retireDeprovisionedDeviceCode(ctx, d, "client-1", "user-1", "device-1")
		})
	})
}
