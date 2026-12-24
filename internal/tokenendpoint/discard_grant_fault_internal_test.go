package tokenendpoint

import (
	"bytes"
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestDiscardGrant_LogsAFailedRevocation keeps the grant of a poll that issued
// nothing. It counts as the subject's consent, so the log says it is there.
func TestDiscardGrant_LogsAFailedRevocation(t *testing.T) {
	t.Parallel()
	expectDroppedWriteLine(t, string(auditevent.StageGrantRevoke), "", nil, func(ctx context.Context, d Deps) {
		discardGrant(ctx, d, "grant-1")
	})
}

// TestDiscardGrant_RecordAlreadyGone writes no line: nothing is left behind.
func TestDiscardGrant_RecordAlreadyGone(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	works := &cleanupCalls{}
	deps := works.deps(&log)
	deps.Grants = cleanupGrants{nil, &cleanupCalls{err: store.ErrNotFound}}
	discardGrant(t.Context(), deps, "grant-1")
	if log.Len() != 0 {
		t.Errorf("log = %q, want none", log.String())
	}
}
