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
// acr is named in error_description with "?" for each character that may not
// appear there (RFC 6749 §5.2).
func TestServe_ACRRejectionDescriptionStaysPrintable(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"urn:gold":      "urn:gold",
		`urn:"gold"`:    "urn:?gold?",
		`urn:\\gold`:    "urn:??gold",
		"urn:\x1b[31m":  "urn:?[31m",
		"urn:g\u00f6ld": "urn:g?ld",
	}
	clock := fixedClock{now: time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)}
	for value, named := range cases {
		want := "acr_values entry " + named + " is not advertised in acr_values_supported"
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
