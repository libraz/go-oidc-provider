package devicecodeendpoint_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestHandlerAuthorizationDetails pins that an OP with authorization_details
// enabled refuses the parameter here by name, and that an omitted value or an
// OP without the feature leaves the request unaffected.
func TestHandlerAuthorizationDetails(t *testing.T) {
	t.Parallel()
	const details = `[{"type":"payment"}]`
	for _, tc := range []struct {
		name    string
		enabled bool
		values  []string
		status  int
	}{
		{"enabled", true, []string{details}, http.StatusBadRequest},
		{"enabled, not JSON", true, []string{"x"}, http.StatusBadRequest},
		{"enabled, empty value", true, []string{""}, http.StatusOK},
		{"enabled, repeated", true, []string{"", details}, http.StatusBadRequest},
		{"disabled", false, []string{details}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, deps := newFixture(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), store.Client{
				ID:                      "device-client",
				PublicClient:            true,
				TokenEndpointAuthMethod: "none",
				GrantTypes:              []string{grant.DeviceCode.String()},
				Scopes:                  []string{"openid"},
			})
			deps.AuthorizationDetailsEnabled = tc.enabled
			rec := postForm(t, deps, url.Values{
				"client_id": {"device-client"}, "scope": {"openid"}, "authorization_details": tc.values,
			})
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.status, rec.Body.String())
			}
			if tc.status == http.StatusOK {
				return
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if body["error"] != "invalid_request" || !strings.Contains(body["error_description"], "authorization_details") {
				t.Errorf("body = %v, want invalid_request naming authorization_details", body)
			}
		})
	}
}
