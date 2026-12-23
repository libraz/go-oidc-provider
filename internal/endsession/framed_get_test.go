package endsession_test

import (
	"cmp"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/cookie"
)

// TestHandler_GETOutsideATopLevelPage loads the logout URL the way a frame
// or a script does. The browser may withhold the SameSite=Lax session cookie
// there, so without it the endpoint must not report a sign-out.
func TestHandler_GETOutsideATopLevelPage(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		dest, site string
		withCookie bool
		want       int
		wantLive   bool
	}{
		"frame without the cookie":        {dest: "iframe", want: http.StatusBadRequest, wantLive: true},
		"same-site frame, no cookie":      {dest: "iframe", site: "same-site", want: http.StatusBadRequest, wantLive: true},
		"same-site fetch, no cookie":      {dest: "empty", site: "same-site", want: http.StatusFound, wantLive: true},
		"image without the cookie":        {dest: "image", want: http.StatusBadRequest, wantLive: true},
		"fetch without the cookie":        {dest: "empty", want: http.StatusBadRequest, wantLive: true},
		"frame that carries the cookie":   {dest: "iframe", withCookie: true, want: http.StatusFound},
		"top-level page without a cookie": {dest: "document", want: http.StatusFound, wantLive: true},
		"no fetch metadata, no cookie":    {want: http.StatusFound, wantLive: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			sessionCookie, sessionID := h.issueSession(t)
			r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, h.endSessionPath+"?"+h.hintedLogout(t).Encode(), http.NoBody)
			if tc.dest != "" {
				r.Header.Set("Sec-Fetch-Dest", tc.dest)
				r.Header.Set("Sec-Fetch-Site", cmp.Or(tc.site, "cross-site"))
			}
			if tc.withCookie {
				r.AddCookie(&http.Cookie{Name: cookie.SessionProfile.Name, Value: sessionCookie})
			}
			w := httptest.NewRecorder()
			h.handler.ServeHTTP(w, r)
			resp := w.Result()
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("status=%d want %d", resp.StatusCode, tc.want)
			}
			if tc.want == http.StatusBadRequest && (resp.Header.Get("Location") != "" || hasAnySessionCookie(resp)) {
				t.Errorf("refusal carries location=%q cookies=%v", resp.Header.Get("Location"), resp.Cookies())
			}
			if got := sessionLive(t, h, sessionID); got != tc.wantLive {
				t.Errorf("session live=%v want %v", got, tc.wantLive)
			}
		})
	}
}
