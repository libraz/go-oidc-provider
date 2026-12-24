package tokenendpoint

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestRetireDeprovisioned_ReportsWhatHappened refuses a redemption whose
// subject is gone. token.revoked says that nothing is left to redeem, so a
// store that fails raises token.revoke_failed in its place, with one line.
func TestRetireDeprovisioned_ReportsWhatHappened(t *testing.T) {
	t.Parallel()
	const cause = "dial tcp 10.1.2.3:5432: connection refused"
	for name, tc := range map[string]struct {
		retire func(context.Context, Deps)
		stage  auditevent.FailureStage
		extras map[string]any // beside the stage
		secret string
		// quiet lists the answers of a store that has nothing left to retire.
		quiet []error
	}{
		"ciba": {
			func(ctx context.Context, d Deps) {
				retireDeprovisionedCIBARequest(ctx, d, "client-1", "user-1", "request-1")
			}, auditevent.StageCIBARequestRedeem,
			map[string]any{"surface": "subject_deprovisioned_approval", "grant_type": grantTypeCIBA},
			"request-1",
			[]error{store.ErrNotFound, store.ErrAlreadyConsumed, store.ErrConflict},
		},
		"device": {
			func(ctx context.Context, d Deps) {
				retireDeprovisionedDeviceCode(ctx, d, "client-1", "user-1", "device-1")
			}, auditevent.StageDeviceCodeRedeem,
			map[string]any{"surface": "subject_deprovisioned_approval", "grant_type": grantTypeDeviceCode},
			"device-1",
			[]error{store.ErrNotFound, store.ErrAlreadyConsumed, store.ErrConflict},
		},
		"grant": {
			func(ctx context.Context, d Deps) {
				d.OpaqueAccessTokens = nil
				retireDeprovisionedGrant(ctx, d, deprovisionedRedemption{ClientID: "client-1", Subject: "user-1", GrantID: "grant-1"})
			}, auditevent.StageTokenRevoke,
			map[string]any{"surface": "subject_deprovisioned_refresh_tokens", "grant_id": "grant-1"},
			"", nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, err := range append([]error{nil, errors.New(cause)}, tc.quiet...) {
				var log bytes.Buffer
				capture := &captureEmitter{}
				deps := (&cleanupCalls{err: err}).deps(&log)
				deps.Audit = audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), capture)
				tc.retire(t.Context(), deps)

				revoked := findEvent(capture.events, auditTokenRevoked, audit.LevelWarn)
				failed := findEvent(capture.events, auditTokenRevokeFailed, audit.LevelError)
				if err == nil || err.Error() != cause {
					if revoked == nil || failed != nil || log.Len() != 0 {
						t.Errorf("store answers %v: events %+v, log %q; want %s and no line", err, capture.events, &log, auditTokenRevoked)
					}
					continue
				}
				if revoked != nil || failed == nil {
					t.Fatalf("store fails: events %+v, want %s alone", capture.events, auditTokenRevokeFailed)
				}
				want := auditevent.FailureExtras(tc.stage, false)
				maps.Copy(want, tc.extras)
				if failed.ActorID != "user-1" || failed.ClientID != "client-1" || !maps.Equal(failed.Extras, want) {
					t.Errorf("event = %+v, want user-1, client-1 and %v", failed, want)
				}
				line := log.String()
				if strings.Count(line, "\n") != 1 || !strings.Contains(line, "level=ERROR") || !strings.Contains(line, cause) {
					t.Errorf("log = %q, want one ERROR line with the cause", line)
				}
				if tc.secret != "" && strings.Contains(line, tc.secret) {
					t.Errorf("log = %q names the credential", line)
				}
			}
		})
	}
}
