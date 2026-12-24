package authorizeendpoint

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestLockedUsername_LogsAFault fails what decides whether a locked sign-in
// page may show the hinted username. The page shows none, as for a username
// that belongs to nobody, so the log is the only sign of the fault.
func TestLockedUsername_LogsAFault(t *testing.T) {
	t.Parallel()

	down := errors.New("connection refused")
	for name, tc := range map[string]struct {
		user, project error
		left, removed bool // the caller gave up; the client was removed
		stage         string
	}{
		"user store fault":            {user: down, stage: "user_lookup"},
		"unknown username":            {user: store.ErrNotFound},
		"user lookup, caller left":    {user: context.Canceled, left: true},
		"projection fault":            {project: down, stage: "subject_project"},
		"projection, caller left":     {project: context.Canceled, left: true},
		"client removed since":        {removed: true},
		"username of another account": {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clients := inmem.New()
			if !tc.removed {
				if err := clients.RegisterClient(t.Context(), &store.Client{ID: "rp"}); err != nil {
					t.Fatalf("RegisterClient: %v", err)
				}
			}
			var log bytes.Buffer
			deps := resolved{endpoint: auditevent.EndpointInteraction, Deps: Deps{
				Clients: clients,
				Audit:   audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), nil),
				UserByUsername: func(context.Context, string) (*store.User, error) {
					if tc.user != nil {
						return nil, tc.user
					}
					return &store.User{Subject: "account-b"}, nil
				},
				SubjectProjector: func(_ context.Context, raw string, _ *store.Client) (string, error) {
					return "pairwise-" + raw, tc.project
				},
			}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.left {
				cancel()
			}
			req := authorize.RequestSnapshot{ClientID: "rp", LoginHint: "bob", IDTokenHintSubject: "pairwise-account-a"}.ToRequest()
			if got := lockedUsername(ctx, deps, req); got != "" {
				t.Errorf("username = %q, want none", got)
			}
			out := log.String()
			if tc.stage == "" {
				if out != "" {
					t.Errorf("log = %q, want nothing", out)
				}
				return
			}
			if strings.Count(out, "\n") != 1 {
				t.Errorf("log = %q, want one line", out)
			}
			for _, want := range []string{"level=ERROR", "client_id=rp", "failure_stage=" + tc.stage, "endpoint=" + string(auditevent.EndpointInteraction), down.Error()} {
				if !strings.Contains(out, want) {
					t.Errorf("log = %q, want %q in it", out, want)
				}
			}
			if strings.Contains(out, "bob") || strings.Contains(out, "account") {
				t.Errorf("log = %q names the user", out)
			}
		})
	}
}
