package grantmgmtendpoint_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/grantmgmtendpoint"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestHandler_AuthnFailureAudited pins that a refused client leaves the
// same audit trail here as at the token endpoint: a grant_id read out of
// a log is probed through failed authentications, and the wire answer
// alone tells an operator nothing.
func TestHandler_AuthnFailureAudited(t *testing.T) {
	t.Parallel()

	const publicID = "client-gm-public"
	cases := []struct {
		name, method, query, clientID string
		basic                         bool
	}{
		{"query with a wrong secret", http.MethodGet, "", "", true},
		{"revoke with a wrong secret", http.MethodDelete, "", "", true},
		{"query by a public client", http.MethodGet, "?client_id=" + publicID, publicID, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, func(d *grantmgmtendpoint.Deps) {
				d.QueryEnabled, d.RevokeEnabled = true, true
				d.AllowedClientAuthMethods = []clientauth.Method{clientauth.MethodSecretBasic, clientauth.MethodNone}
			})
			if err := f.store.RegisterClient(context.Background(), &store.Client{
				ID: publicID, PublicClient: true, TokenEndpointAuthMethod: "none",
			}); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			f.seedGrant(t, "grant-audited")
			clientID := tc.clientID
			if clientID == "" {
				clientID = f.client.ID
			}

			req, err := http.NewRequestWithContext(context.Background(), tc.method, f.endpoint+"/grant-audited"+tc.query, http.NoBody)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			if tc.basic {
				req.SetBasicAuth(clientID, "wrong")
			}
			resp, err := f.server.Client().Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status=%d, want 401", resp.StatusCode)
			}

			f.audit.mu.Lock()
			defer f.audit.mu.Unlock()
			if len(f.audit.events) != 1 {
				t.Fatalf("got %d audit events, want 1: %+v", len(f.audit.events), f.audit.events)
			}
			ev := f.audit.events[0]
			if ev.Name != endpointsupport.EventClientAuthnFailure || ev.ClientID != clientID {
				t.Errorf("event=%q client=%q, want %q for %q",
					ev.Name, ev.ClientID, endpointsupport.EventClientAuthnFailure, clientID)
			}
			if got := ev.Extras["reason"]; got != "invalid_client_credentials" {
				t.Errorf("reason=%v, want invalid_client_credentials", got)
			}
		})
	}
}
