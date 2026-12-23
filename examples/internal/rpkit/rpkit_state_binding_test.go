//go:build example

package rpkit_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/examples/internal/rpkit"
)

// startFlow drives /login and returns the callback query the OP would
// send back together with the cookies the browser now holds.
func startFlow(t *testing.T, h http.Handler, issuer string) (url.Values, *http.Cookie) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://rp.example/login", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("/login status = %d, want 302; body = %q", rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("/login set %d cookies, want 1", len(cookies))
	}
	return url.Values{"state": {loc.Query().Get("state")}, "code": {"code-1"}, "iss": {issuer}}, cookies[0]
}

func callbackWith(t *testing.T, h http.Handler, q url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
		"http://rp.example/callback?"+q.Encode(), nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	h.ServeHTTP(rec, req)
	return rec
}

// TestCodeFlowCallback_RequiresTheBrowserThatStartedIt pins that state is
// bound to the browser, that a refused callback leaves the flow usable,
// and that two tabs can be in flight at once.
func TestCodeFlowCallback_RequiresTheBrowserThatStartedIt(t *testing.T) {
	t.Parallel()

	h, issuer := newCodeFlowOn(t)
	first, firstCookie := startFlow(t, h, issuer)
	second, secondCookie := startFlow(t, h, issuer)

	for name, cookies := range map[string][]*http.Cookie{
		"no cookie":            nil,
		"another flow's state": {secondCookie},
	} {
		rec := callbackWith(t, h, first, cookies...)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "this browser") {
			t.Fatalf("%s: status = %d, body = %q; want 400 refusal", name, rec.Code, rec.Body.String())
		}
	}

	// The fake OP has no token endpoint, so 502 means the callback was accepted.
	for name, q := range map[string]url.Values{"first tab": first, "second tab": second} {
		rec := callbackWith(t, h, q, firstCookie, secondCookie)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("%s: status = %d, want 502; body = %q", name, rec.Code, rec.Body.String())
		}
		cleared := rec.Result().Cookies()
		if len(cleared) != 1 || cleared[0].MaxAge >= 0 {
			t.Errorf("%s: cookies = %v, want the state cookie cleared", name, cleared)
		}
	}
}

func TestCodeFlowLogin_StateCookieAttributes(t *testing.T) {
	t.Parallel()

	for redirect, secure := range map[string]bool{
		"http://rp.example/app/callback":  false,
		"https://rp.example/app/callback": true,
	} {
		issuer, cleanup := fakeOP(t)
		t.Cleanup(cleanup)
		cf, err := rpkit.New(context.Background(), rpkit.Options{Issuer: issuer, ClientID: "demo-rp", RedirectURL: redirect})
		if err != nil {
			t.Fatalf("rpkit.New: %v", err)
		}
		_, c := startFlow(t, cf.Handler(), issuer)
		if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/app/callback" || c.MaxAge <= 0 || c.Secure != secure {
			t.Errorf("%s: cookie = %+v", redirect, c)
		}
	}
}

func TestFAPI2Callback_RequiresTheBrowserThatStartedIt(t *testing.T) {
	t.Parallel()

	op := newFAPI2FakeOP(t, craftedCnfJKT)
	h, q, cookies := driveFAPI2Login(t, op)

	rec := callbackWith(t, h, q)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "this browser") {
		t.Fatalf("no cookie: status = %d, body = %q; want 400 refusal", rec.Code, rec.Body.String())
	}
	if rec = callbackWith(t, h, q, cookies...); rec.Code != http.StatusFound {
		t.Fatalf("own cookie: status = %d, want 302; body = %q", rec.Code, rec.Body.String())
	}
}

func TestFAPI2Callback_RejectsForeignNonce(t *testing.T) {
	t.Parallel()

	op := newFAPI2FakeOP(t, craftedCnfJKT)
	op.idNonce = "nonce-from-another-attempt"
	h, q, cookies := driveFAPI2Login(t, op)

	rec := callbackWith(t, h, q, cookies...)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "nonce mismatch") {
		t.Fatalf("status = %d, body = %q; want 502 nonce mismatch", rec.Code, rec.Body.String())
	}
}
