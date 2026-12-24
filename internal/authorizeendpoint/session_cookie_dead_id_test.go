package authorizeendpoint_test

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/cookie"
)

// A tab that still sends the session ID from before a sign-in is told to sign
// in, but its answer leaves the cookie alone: it may arrive after the answer
// of that sign-in, whose cookie it would drop.
func TestEndToEnd_AnswerToAnEndedSessionKeepsTheCookie(t *testing.T) {
	t.Parallel()
	const subject = "user-1"
	for _, prompt := range []string{"none", "login"} {
		t.Run(prompt, func(t *testing.T) {
			t.Parallel()
			f := newE2EFlow(t, "rp-ended-session")
			origin, err := url.Parse(f.tk.Server.URL)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			f.completeLogin(t, f.authorize(t, f.values()), subject)
			before := findCookie(f.client.Jar.Cookies(origin), cookie.SessionProfile.Name)
			again := f.values()
			again.Set("prompt", "login")
			f.completeLogin(t, f.authorize(t, again), subject)
			after := findCookie(f.client.Jar.Cookies(origin), cookie.SessionProfile.Name)
			if before == nil || after == nil || before.Value == after.Value {
				t.Fatalf("session cookie before = %v, after = %v, want two different ones", before, after)
			}

			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatalf("cookiejar.New: %v", err)
			}
			jar.SetCookies(origin, []*http.Cookie{before})
			tab := *f
			tab.client = f.tk.HTTPClient(jar)
			values := f.values()
			values.Set("prompt", prompt)
			late, err := newGet(f.tk.Server.URL + "/oidc/auth?" + values.Encode()).Do(tab.client)
			if err != nil {
				t.Fatalf("GET /authorize: %v", err)
			}
			defer late.Body.Close()
			location, err := late.Location()
			if err != nil {
				t.Fatalf("status = %d without a Location: %v", late.StatusCode, err)
			}
			if prompt == "none" && location.Query().Get("error") != "login_required" {
				t.Errorf("answer = %s, want login_required", location)
			}
			if got := findCookie(late.Cookies(), cookie.SessionProfile.Name); got != nil {
				t.Errorf("Set-Cookie = %v, want the session cookie untouched", got)
			}

			silent := f.values()
			silent.Set("prompt", "none")
			f.client.Jar.SetCookies(origin, late.Cookies())
			if answer := f.authorize(t, silent).Query(); answer.Get("code") == "" {
				t.Errorf("browser that signed in again: answer = %v, want a code", answer)
			}
			// The cookie left behind is no obstacle: the next sign-in replaces it.
			if prompt == "login" {
				tab.completeLogin(t, location, subject)
				if answer := tab.authorize(t, silent).Query(); answer.Get("code") == "" {
					t.Errorf("tab that signed in with the old cookie: answer = %v, want a code", answer)
				}
			}
		})
	}
}
