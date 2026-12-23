package devicecodeendpoint_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/devicecode"
	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
)

type captureEmitter struct{ events []audit.Event }

func (c *captureEmitter) Emit(_ context.Context, ev audit.Event) { c.events = append(c.events, ev) }

// TestHandlerAuditsParameterRejections pins that every parameter gate
// raises device_authorization.rejected once with a stable reason.
func TestHandlerAuditsParameterRejections(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, param, value string
		reason             string
	}{
		{"unregistered scope", "scope", "openid email", "scope_not_registered"},
		{"restricted scope", "scope", "admin", "scope_restricted"},
		{"restricted scope by default", "scope", "", "scope_restricted"},
		{"resource", "resource", "https://other.example", "resource_rejected"},
		{"authorization_details", "authorization_details", `[{"type":"payment"}]`, "authorization_details_unsupported"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, deps := newFixture(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), store.Client{
				ID:                      "device-client",
				PublicClient:            true,
				TokenEndpointAuthMethod: "none",
				GrantTypes:              []string{grant.DeviceCode.String()},
				Scopes:                  []string{"openid", "admin"},
				Resources:               []string{"https://api.example"},
			})
			emitter := &captureEmitter{}
			deps.Audit = emitter
			deps.AuthorizationDetailsEnabled = true
			deps.Scopes = scoperegistry.New([]scoperegistry.Entry{
				{Name: "admin", AllowedClients: []string{"admin-console"}},
			})
			form := url.Values{"client_id": {"device-client"}, "scope": {"openid"}}
			form.Set(tc.param, tc.value)
			if rec := postForm(t, deps, form); rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			var reasons []any
			for _, ev := range emitter.events {
				if ev.Name == devicecode.AuditAuthorizationRejected {
					reasons = append(reasons, ev.Extras["reason"])
				}
			}
			if len(reasons) != 1 || reasons[0] != tc.reason {
				t.Errorf("rejection reasons = %v, want [%s]", reasons, tc.reason)
			}
		})
	}
}
