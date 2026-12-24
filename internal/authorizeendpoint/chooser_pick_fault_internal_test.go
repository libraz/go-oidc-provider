package authorizeendpoint

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/cookie"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestChooserPick_LogsASessionStoreFault reads the picked session from a store
// that fails. The user signs in again as for a session that ended, so the log
// is the only sign of the fault.
func TestChooserPick_LogsASessionStoreFault(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		err   error
		left  bool // the caller gave up on the request
		lines int
	}{
		"store fault":   {err: errors.New("connection refused"), lines: 1},
		"session ended": {err: store.ErrNotFound},
		"caller left":   {err: context.Canceled, left: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cookieCodec, err := cookie.NewCodec(bytes.Repeat([]byte{0x44}, 32))
			if err != nil {
				t.Fatalf("cookie.NewCodec: %v", err)
			}
			sessionCodec, err := sessions.NewCodec(cookieCodec)
			if err != nil {
				t.Fatalf("sessions.NewCodec: %v", err)
			}
			manager, err := sessions.NewManager(sessions.Config{
				Codec: sessionCodec,
				Store: authContextFaultStore{err: tc.err},
				Clock: func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("sessions.NewManager: %v", err)
			}
			var log bytes.Buffer
			deps := resolved{Deps: Deps{
				Sessions: manager,
				Audit:    audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), nil),
			}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.left {
				cancel()
			}
			pick := chooserPick(deps, authorize.RequestState{}, now)(ctx, authn.State{
				Subject:                  "user-1",
				ClientID:                 "client-1",
				ChooserBoundSubject:      true,
				ChooserGroupID:           "group-1",
				ChooserSelectedSessionID: "session-1",
			})
			if pick != nil {
				t.Errorf("pick = %+v, want none", pick)
			}
			out := log.String()
			if got := strings.Count(out, "\n"); got != tc.lines {
				t.Errorf("%d log lines, want %d: %s", got, tc.lines, out)
			}
			if tc.lines == 0 {
				return
			}
			for _, want := range []string{"level=ERROR", "client_id=client-1", "failure_stage=auth_context_read", "connection refused"} {
				if !strings.Contains(out, want) {
					t.Errorf("log = %q, want %q in it", out, want)
				}
			}
			if strings.Contains(out, "session-1") {
				t.Errorf("log = %q, want no session id", out)
			}
		})
	}
}
