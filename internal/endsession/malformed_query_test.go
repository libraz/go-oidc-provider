package endsession_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHandler_MalformedParametersRefusedOnBothMethods pins that a pair
// that does not decode is refused whichever channel carries it, rather
// than dropped on GET and refused on POST.
func TestHandler_MalformedParametersRefusedOnBothMethods(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"bad escape":          "client_id=rp&state=%zz",
		"semicolon separator": "client_id=rp;state=x",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			get := httptest.NewRequestWithContext(t.Context(), http.MethodGet, h.endSessionPath+"?"+raw, http.NoBody)
			post := httptest.NewRequestWithContext(t.Context(), http.MethodPost, h.endSessionPath, strings.NewReader(raw))
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, r := range []*http.Request{get, post} {
				w := httptest.NewRecorder()
				h.handler.ServeHTTP(w, r)
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "malformed") {
					t.Errorf("%s: status=%d body=%q, want 400 naming the malformed input", r.Method, w.Code, w.Body.String())
				}
			}
		})
	}
}
