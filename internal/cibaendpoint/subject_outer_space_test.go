package cibaendpoint_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/cibaendpoint"
)

// TestServe_ResolvedUnusableSubject pins that a hint resolved to a subject
// with white space at either end, or to one no shipped store can hold, is
// refused like an empty one.
func TestServe_ResolvedUnusableSubject(t *testing.T) {
	t.Parallel()

	for subject, want := range map[string]int{
		"user-123": http.StatusOK, "user 123": http.StatusOK,
		"user-123 ": http.StatusBadRequest, " user-123": http.StatusBadRequest, "": http.StatusBadRequest,
		strings.Repeat("s", 255): http.StatusOK, strings.Repeat("s", 256): http.StatusBadRequest,
		"user\x00-123": http.StatusBadRequest, "user\xff-123": http.StatusBadRequest,
	} {
		t.Run(subject, func(t *testing.T) {
			t.Parallel()
			c := fixedClock{now: time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)}
			deps := newDeps(newTestStore(t, c), c)
			deps.HintResolver = fakeResolver{subject: subject}
			form := url.Values{"scope": {"openid"}, "login_hint": {"alice"}}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/bc-authorize", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(testClientID, testClientSecret)
			rec := httptest.NewRecorder()
			cibaendpoint.Handler(deps).ServeHTTP(rec, req)
			if rec.Code != want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, want, rec.Body.String())
			}
			if want == http.StatusOK {
				return
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if body["error"] != wireLoginRequired {
				t.Errorf("error = %q, want %q", body["error"], wireLoginRequired)
			}
		})
	}
}
