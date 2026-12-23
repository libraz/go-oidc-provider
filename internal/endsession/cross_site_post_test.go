package endsession_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/csrf"
	"github.com/libraz/go-oidc-provider/internal/endsession"
	"github.com/libraz/go-oidc-provider/op/store"
)

// postFrom submits a relying party's logout form the way a browser on
// another site does: without the SameSite=Lax session cookie.
func postFrom(h *harness, form url.Values, headers map[string]string) *http.Response {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, h.endSessionPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, r)
	return w.Result()
}

func crossSiteHeaders() map[string]string {
	return map[string]string{"Origin": "https://rp.example.com", "Sec-Fetch-Site": "cross-site"}
}

func sessionLive(t *testing.T, h *harness, id string) bool {
	t.Helper()
	_, err := h.store.Sessions().Find(context.Background(), id)
	return err == nil
}

// followToGET resolves the 303 the way a browser does and sends the GET with
// the session cookie a top-level navigation carries.
func followToGET(t *testing.T, h *harness, resp *http.Response, sessionCookie string) *http.Response {
	t.Helper()
	base, err := url.Parse("https://op.example.com" + h.endSessionPath)
	if err != nil {
		t.Fatal(err)
	}
	target, err := base.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("Location: %v", err)
	}
	if target.Host != base.Host || target.Path != base.Path {
		t.Fatalf("Location resolves to %s, want the logout endpoint", target)
	}
	return h.doGET(t, target.Query(), sessionCookie)
}

func TestHandler_CrossSitePOSTContinuesAsGET(t *testing.T) {
	t.Parallel()

	for name, headers := range map[string]map[string]string{
		"fetch metadata and origin": crossSiteHeaders(),
		"origin only":               {"Origin": "https://rp.example.com"},
		"opaque origin":             {"Origin": "null"},
		"same-site frame":           {"Origin": "https://rp.op.example.com", "Sec-Fetch-Site": "same-site", "Sec-Fetch-Dest": "iframe"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			allow, err := csrf.NewAllowlist([]string{"https://op.example.com", "https://rp.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			h := mountVariant(newHarness(t), func(d *endsession.Deps) { d.Origins = allow })
			sessionCookie, sessionID := h.issueSession(t)
			resp := postFrom(h, url.Values{
				"id_token_hint":            {h.signIDToken(t, nil)},
				"post_logout_redirect_uri": {h.postLogoutURI},
				"state":                    {"a b&c"},
			}, headers)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusSeeOther {
				t.Fatalf("status=%d want 303", resp.StatusCode)
			}
			if hasAnySessionCookie(resp) {
				t.Errorf("session cookie rewritten: %v", resp.Cookies())
			}
			if !sessionLive(t, h, sessionID) {
				t.Fatal("the POST itself ended the session")
			}

			got := followToGET(t, h, resp, sessionCookie)
			defer got.Body.Close()
			if want := h.postLogoutURI + "?state=a+b%26c"; got.StatusCode != http.StatusFound || got.Header.Get("Location") != want {
				t.Errorf("GET status=%d location=%q, want 302 to %q", got.StatusCode, got.Header.Get("Location"), want)
			}
			if sessionLive(t, h, sessionID) {
				t.Error("session is live after the relying party was told the user signed out")
			}
		})
	}
}

// TestHandler_CrossSitePOSTGETNeverRedirectsBack covers a browser with no
// session at all: the GET answers instead of bouncing again.
func TestHandler_CrossSitePOSTGETNeverRedirectsBack(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	resp := postFrom(h, url.Values{
		"id_token_hint":            {h.signIDToken(t, nil)},
		"post_logout_redirect_uri": {h.postLogoutURI},
	}, crossSiteHeaders())
	defer resp.Body.Close()
	got := followToGET(t, h, resp, "")
	defer got.Body.Close()
	if got.StatusCode != http.StatusFound || got.Header.Get("Location") != h.postLogoutURI {
		t.Errorf("status=%d location=%q, want 302 to the relying party", got.StatusCode, got.Header.Get("Location"))
	}
}

// TestHandler_CrossSitePOSTTooLongForAQueryAsksTheUser drops the hint that
// does not fit, so the GET confirms instead of claiming a sign-out.
func TestHandler_CrossSitePOSTTooLongForAQueryAsksTheUser(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sessionCookie, sessionID := h.issueSession(t)
	hint := h.signIDToken(t, func(c map[string]any) { c["pad"] = strings.Repeat("x", 8*1024) })
	resp := postFrom(h, url.Values{
		"id_token_hint":            {hint},
		"post_logout_redirect_uri": {h.postLogoutURI},
	}, crossSiteHeaders())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status=%d want 303", resp.StatusCode)
	}
	got := followToGET(t, h, resp, sessionCookie)
	if body := readBody(t, got); got.StatusCode != http.StatusOK || !strings.Contains(body, "Confirm sign-out") || !strings.Contains(body, h.clientID) {
		t.Errorf("status=%d body=%s, want the confirmation page for the client", got.StatusCode, body)
	}
	if !sessionLive(t, h, sessionID) {
		t.Error("session ended without the user's confirmation")
	}

	long := "https://rp.example.com/" + strings.Repeat("p", 9*1024)
	if err := h.store.RegisterClient(context.Background(), &store.Client{ID: "long", PostLogoutRedirectURIs: []string{long}}); err != nil {
		t.Fatal(err)
	}
	refused := postFrom(h, url.Values{"client_id": {"long"}, "post_logout_redirect_uri": {long}}, crossSiteHeaders())
	defer refused.Body.Close()
	if refused.StatusCode != http.StatusRequestURITooLong {
		t.Errorf("status=%d want 414 when no form of the query fits", refused.StatusCode)
	}
}

// TestHandler_POSTWithoutCookieOutsideACrossSitePage keeps the direct answer
// for a non-browser client and for pages of the OP's own site, whose POST
// carries a SameSite=Lax cookie: no cookie there means no session.
func TestHandler_POSTWithoutCookieOutsideACrossSitePage(t *testing.T) {
	t.Parallel()

	for name, headers := range map[string]map[string]string{
		"no browser headers": nil,
		"own page":           {"Origin": "https://op.example.com", "Sec-Fetch-Site": "same-origin"},
		"own origin only":    {"Origin": "https://op.example.com"},
		"user initiated":     {"Sec-Fetch-Site": "none"},
		"sibling subdomain":  {"Origin": "https://login.op.example.com", "Sec-Fetch-Site": "same-site", "Sec-Fetch-Dest": "document"},
		"same-site script":   {"Origin": "https://login.op.example.com", "Sec-Fetch-Site": "same-site", "Sec-Fetch-Dest": "empty"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			resp := postFrom(h, url.Values{
				"id_token_hint":            {h.signIDToken(t, nil)},
				"post_logout_redirect_uri": {h.postLogoutURI},
			}, headers)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != h.postLogoutURI {
				t.Errorf("status=%d location=%q, want 302 to the relying party", resp.StatusCode, resp.Header.Get("Location"))
			}
		})
	}
}
