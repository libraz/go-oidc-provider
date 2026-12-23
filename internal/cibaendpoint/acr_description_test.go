package cibaendpoint_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/cibaendpoint"
)

// TestServe_ACRRejectionDescriptionStaysPrintable pins that an unsupported
// acr is named in error_description only when every character of it may
// appear there (RFC 6749 §5.2).
func TestServe_ACRRejectionDescriptionStaysPrintable(t *testing.T) {
	t.Parallel()
	const withheld = "an acr_values entry is not advertised in acr_values_supported"
	cases := map[string]string{
		"urn:gold":      "acr_values entry urn:gold is not advertised in acr_values_supported",
		`urn:"gold"`:    withheld,
		`urn:\\gold`:    withheld,
		"urn:\x1b[31m":  withheld,
		"urn:g\u00f6ld": withheld,
	}
	clock := fixedClock{now: time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)}
	for value, want := range cases {
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			deps := newDeps(newTestStore(t, clock), clock)
			deps.ACRValuesSupported = []string{"urn:silver"}
			rec := httptest.NewRecorder()
			cibaendpoint.Handler(deps).ServeHTTP(rec, newRequest(url.Values{
				"scope": {"openid"}, "login_hint": {"alice"}, "acr_values": {value},
			}))
			var body struct {
				Description string `json:"error_description"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if rec.Code != http.StatusBadRequest || body.Description != want {
				t.Errorf("status = %d, error_description = %q; want 400, %q", rec.Code, body.Description, want)
			}
		})
	}
}
