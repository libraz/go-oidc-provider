package revokeendpoint_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/revokeendpoint"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// ancestorFaultStore fails the read of every stored parent handle.
type ancestorFaultStore struct {
	store.RefreshTokenStore
	fail func() error
}

func (s ancestorFaultStore) FindByStoredHandle(context.Context, string) (*store.RefreshToken, error) {
	return nil, s.fail()
}

// TestHandler_UnreadableAncestorIsLogged revokes a rotated refresh token whose
// parent record cannot be read. The chain is revoked below it, so the log is
// the only sign of the fault.
func TestHandler_UnreadableAncestorIsLogged(t *testing.T) {
	t.Parallel()

	const clientID, secret = "client-ancestor", "ancestor-secret"
	clock := fixedClock{now: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}
	for name, tc := range map[string]struct {
		err   error
		left  bool // the caller gives up during the read
		lines int
	}{
		"store fault": {err: errors.New("connection refused"), lines: 1},
		"reclaimed":   {err: store.ErrNotFound},
		"caller left": {err: context.Canceled, left: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			entry, err := keys.GenerateES256("k1")
			if err != nil {
				t.Fatalf("GenerateES256: %v", err)
			}
			set, err := keys.NewSet([]keys.Entry{entry})
			if err != nil {
				t.Fatalf("NewSet: %v", err)
			}
			hash, err := (&clientauth.Argon2id{}).Hash(secret)
			if err != nil {
				t.Fatalf("Hash: %v", err)
			}
			st := inmem.New(inmem.WithClock(clock))
			if err := st.RegisterClient(t.Context(), &store.Client{
				ID: clientID, SecretHash: hash, TokenEndpointAuthMethod: "client_secret_basic", GrantTypes: []string{"refresh_token"},
			}); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			parent := "rt-parent"
			if err := st.RefreshTokens().Save(t.Context(), &store.RefreshToken{
				ID: parent, ClientID: clientID, Subject: "user-1", GrantID: "grant-1",
				CreatedAt: clock.now, ExpiresAt: clock.now.Add(time.Hour),
			}); err != nil {
				t.Fatalf("Save parent: %v", err)
			}
			if err := st.RefreshTokens().Save(t.Context(), &store.RefreshToken{
				ID: "rt-leaf", ParentID: &parent, ClientID: clientID, Subject: "user-1", GrantID: "grant-1",
				CreatedAt: clock.now, ExpiresAt: clock.now.Add(time.Hour),
			}); err != nil {
				t.Fatalf("Save leaf: %v", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reads := 0
			var log bytes.Buffer
			capture := newRevokeAuditCapture()
			form := url.Values{"token": {"rt-leaf"}, "token_type_hint": {"refresh_token"}}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://op.example/revoke", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(clientID, secret)
			rec := httptest.NewRecorder()
			revokeendpoint.Handler(revokeendpoint.Deps{
				Issuer: "https://op.example", Clients: st.Clients(), Keys: set, Clock: clock,
				RefreshTokens: ancestorFaultStore{st.RefreshTokens(), func() error {
					reads++
					if tc.left {
						cancel()
					}
					return tc.err
				}},
				Audit: audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), capture.emitter()),
			}).ServeHTTP(rec, req)

			if rec.Code != http.StatusOK || reads != 1 {
				t.Fatalf("status = %d after %d ancestor reads, want 200 after 1", rec.Code, reads)
			}
			if capture.findEvent("token.revoked") == nil || capture.findEvent("token.revoke_failed") != nil {
				t.Errorf("events = %s, want the revocation reported and no failure", capture.dump())
			}
			out := log.String()
			if got := strings.Count(out, "\n"); got != tc.lines {
				t.Fatalf("%d log lines, want %d: %s", got, tc.lines, out)
			}
			if tc.lines == 0 {
				return
			}
			for _, want := range []string{"level=ERROR", "client_id=" + clientID, "endpoint=revocation", "failure_stage=refresh_token_lookup", tc.err.Error()} {
				if !strings.Contains(out, want) {
					t.Errorf("log = %q, want %q in it", out, want)
				}
			}
			if strings.Contains(out, "rt-") {
				t.Errorf("log = %q names a token", out)
			}
		})
	}
}
