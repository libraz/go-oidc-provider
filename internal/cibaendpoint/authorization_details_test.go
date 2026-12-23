package cibaendpoint_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/cibaendpoint"
)

// TestServe_AuthorizationDetails pins that an OP with authorization_details
// enabled refuses the parameter here by name, on the form and inside a signed
// request object alike, and that an omitted value or an OP without the
// feature leaves the request unaffected.
func TestServe_AuthorizationDetails(t *testing.T) {
	t.Parallel()
	const details = `[{"type":"payment"}]`
	for _, tc := range []struct {
		name    string
		enabled bool
		form    []string
		claim   any
		status  int
	}{
		{"form", true, []string{details}, nil, http.StatusBadRequest},
		{"form, not JSON", true, []string{"x"}, nil, http.StatusBadRequest},
		{"form, empty value", true, []string{""}, nil, http.StatusOK},
		{"form, repeated", true, []string{"", details}, nil, http.StatusBadRequest},
		{"form, disabled", false, []string{details}, nil, http.StatusOK},
		{"request object", true, nil, []any{map[string]any{"type": "payment"}}, http.StatusBadRequest},
		{"request object, disabled", false, nil, []any{map[string]any{"type": "payment"}}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newJARFixture(t)
			f.deps.AuthorizationDetailsEnabled = tc.enabled
			form := url.Values{"scope": {"openid"}, "login_hint": {"alice@example"}, "authorization_details": tc.form}
			if tc.claim != nil {
				claims := f.happyClaims()
				claims["authorization_details"] = tc.claim
				form = url.Values{"request": {f.jarSign(t, claims)}}
			}
			rec := httptest.NewRecorder()
			cibaendpoint.Handler(f.deps).ServeHTTP(rec, jarPostRequest(form))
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
