package tokenendpoint

import (
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestDiscardGrant_LogsAFailedDelete keeps the grant of a poll that issued
// nothing. It counts as the subject's consent, so the log says it is there.
func TestDiscardGrant_LogsAFailedDelete(t *testing.T) {
	t.Parallel()
	expectDroppedWriteLine(t, string(auditevent.StageGrantRevoke), "", []error{store.ErrNotFound}, func(ctx context.Context, d Deps) {
		discardGrant(ctx, d, "grant-1")
	})
}
