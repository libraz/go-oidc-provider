package cibaendpoint_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/cibaendpoint"
)

// The text rule holds for the form and for the claims of a request object,
// scope included: only a space separates its values (RFC 6749 §3.3).
func TestServe_RefusesControlCharacters(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ param, value string }{
		"tab between scopes":    {"scope", "openid\tprofile"},
		"NUL in acr_values":     {"acr_values", "urn:acr:1\x00"},
		"line feed in resource": {"resource", "https://api.example/\n"},
		"line feed in hint":     {"login_hint", "alice@example\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newJARFixture(t)
			claims := f.happyClaims()
			claims[tc.param] = tc.value
			form := url.Values{"scope": {"openid"}, "login_hint": {"alice@example"}}
			form.Set(tc.param, tc.value)
			for source, sent := range map[string]url.Values{
				"form": form, "request object": {"request": {f.jarSign(t, claims)}},
			} {
				rec := httptest.NewRecorder()
				cibaendpoint.Handler(f.deps).ServeHTTP(rec, jarPostRequest(sent))
				if rec.Code != http.StatusBadRequest {
					t.Errorf("%s: status = %d, want 400; body = %s", source, rec.Code, rec.Body.String())
					continue
				}
				if got := decodeError(t, rec.Body.Bytes()); got != wireInvalidRequest {
					t.Errorf("%s: error = %q, want %q", source, got, wireInvalidRequest)
				}
			}
		})
	}
}
