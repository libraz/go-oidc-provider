//go:build example

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// TestCallbackRequiresTheBrowserThatStartedIt pins that state is bound to
// the browser and that a refused callback leaves the flow usable.
func TestCallbackRequiresTheBrowserThatStartedIt(t *testing.T) {
	t.Parallel()

	rp, issuer := newTestRelyingParty(t)
	login := httptest.NewRecorder()
	rp.login(login, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/login", nil))
	loc, err := url.Parse(login.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	cookies := login.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("/login set %d cookies, want 1", len(cookies))
	}
	if c := cookies[0]; !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/callback" || c.Secure {
		t.Errorf("state cookie = %+v", c)
	}
	target := "/callback?" + url.Values{
		"state": {loc.Query().Get("state")},
		"code":  {"code-1"},
		"iss":   {issuer},
	}.Encode()

	foreign := httptest.NewRecorder()
	rp.callback(foreign, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))
	if foreign.Code != http.StatusBadRequest {
		t.Fatalf("no cookie: status = %d, want 400", foreign.Code)
	}

	// The fake provider has no token endpoint, so 502 means accepted.
	own := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	req.AddCookie(cookies[0])
	rp.callback(own, req)
	if own.Code != http.StatusBadGateway {
		t.Fatalf("own cookie: status = %d, want 502; body = %q", own.Code, own.Body.String())
	}
	if cleared := own.Result().Cookies(); len(cleared) != 1 || cleared[0].MaxAge >= 0 {
		t.Errorf("cookies = %v, want the state cookie cleared", cleared)
	}
}
