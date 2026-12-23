package cibaendpoint_test

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/ciba"
	"github.com/libraz/go-oidc-provider/internal/cibaendpoint"
	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
)

type captureEmitter struct{ events []audit.Event }

func (c *captureEmitter) Emit(_ context.Context, ev audit.Event) { c.events = append(c.events, ev) }

// countingResolver records whether the embedder's resolver was reached.
type countingResolver struct{ calls int }

func (r *countingResolver) Resolve(context.Context, ciba.HintKind, string) (string, error) {
	r.calls++
	return "user-123", nil
}

// TestServe_ParameterRejections pins two properties of every parameter
// gate: the rejection is audited once with a stable reason, and a request
// that fails one never reaches the embedder's hint resolver.
func TestServe_ParameterRejections(t *testing.T) {
	t.Parallel()
	clock := fixedClock{now: time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)}
	tests := []struct {
		param, value string
		reason       string
	}{
		{"scope", "", "scope_missing"},
		{"scope", "profile", "scope_missing_openid"},
		{"scope", "openid admin", "scope_not_registered"},
		{"scope", "openid email", "scope_restricted"},
		{"resource", "https://other.example", "resource_rejected"},
		{"acr_values", "urn:unknown", "acr_values_unsupported"},
		{"binding_message", strings.Repeat("x", ciba.MaxBindingMessageRunes+1), "binding_message_invalid"},
		{"binding_message", "a\x00b", "binding_message_invalid"},
		{"binding_message", "a\u202Eb", "binding_message_invalid"},
		{"requested_expiry", "soon", "requested_expiry_invalid"},
		{"requested_expiry", "601", "requested_expiry_too_long"},
		{"user_code", "1234", "user_code_unsupported"},
		{"client_notification_token", "tok", "client_notification_token_unsupported"},
		{"authorization_details", `[{"type":"payment"}]`, "authorization_details_unsupported"},
	}
	for _, tc := range tests {
		t.Run(tc.reason+"/"+tc.param, func(t *testing.T) {
			t.Parallel()
			emitter, resolver := &captureEmitter{}, &countingResolver{}
			deps := newDeps(newTestStoreWithResources(t, clock, "https://api.example"), clock)
			deps.Audit = emitter
			deps.AuthorizationDetailsEnabled = true
			deps.HintResolver = resolver
			deps.ACRValuesSupported = []string{"urn:known"}
			deps.FAPICIBAProfileActive = true
			deps.Scopes = scoperegistry.New([]scoperegistry.Entry{
				{Name: "email", AllowedClients: []string{"another-client"}},
			})
			form := url.Values{"scope": {"openid"}, "login_hint": {"alice"}}
			form.Set(tc.param, tc.value)

			rec := httptest.NewRecorder()
			cibaendpoint.Handler(deps).ServeHTTP(rec, newRequest(form))
			if rec.Code != 400 {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			var reasons []any
			for _, ev := range emitter.events {
				if ev.Name == ciba.AuditAuthorizationRejected {
					reasons = append(reasons, ev.Extras["reason"])
				}
			}
			if len(reasons) != 1 || reasons[0] != tc.reason {
				t.Errorf("rejection reasons = %v, want [%s]", reasons, tc.reason)
			}
			if resolver.calls != 0 {
				t.Errorf("hint resolver called %d times for a rejected request", resolver.calls)
			}
		})
	}
}
