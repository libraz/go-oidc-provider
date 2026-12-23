//go:build browserverify

package browserverify

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/chromedp/chromedp"
)

// An RP may answer the form_post delivery with a redirect to another origin.
// Browsers apply the posting page's CSP form-action to that redirect, so the
// user reaches the RP's page only while the OP leaves the directive out.
func TestFormPostCallbackMayRedirectCrossOrigin(t *testing.T) {
	chrome := requireChrome(t)
	executedBrowserCases.Add(1)

	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!DOCTYPE html><html><body><p id="home">signed in</p></body></html>`)
	}))
	defer home.Close()

	var mu sync.Mutex
	var posted url.Values
	callback := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		_ = r.ParseForm()
		mu.Lock()
		posted = r.PostForm
		mu.Unlock()
		http.Redirect(w, r, home.URL+"/", http.StatusFound)
	}))
	// The redirect_uri 19-default-ui registers for its client.
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:8081")
	if err != nil {
		t.Fatalf("listen on the registered callback address: %v", err)
	}
	_ = callback.Listener.Close()
	callback.Listener = ln
	callback.Start()
	defer callback.Close()

	stop, _ := startExample(t, "../../19-default-ui")
	defer stop()
	waitForReady(t, defaultOPIssuer+"/.well-known/openid-configuration")

	// The RFC 7636 appendix B challenge; the value only has to be a valid S256 challenge.
	authorizeURL := defaultOPIssuer + "/oidc/auth?" + url.Values{
		"client_id":             {"demo-rp"},
		"response_type":         {"code"},
		"response_mode":         {"form_post"},
		"redirect_uri":          {"http://127.0.0.1:8081/callback"},
		"scope":                 {"openid"},
		"state":                 {"bv-state"},
		"nonce":                 {"bv-nonce"},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
	}.Encode()

	drive := func() error {
		ctx, cancel := newBrowserCtx(chrome)
		defer cancel()
		if err := chromedp.Do(ctx,
			chromedp.Navigate(authorizeURL),
			chromedp.WaitVisible(chromedp.CSS(`input[name="username"]`)),
			chromedp.SendKeys(chromedp.CSS(`input[name="username"]`), "alice"),
			chromedp.SendKeys(chromedp.CSS(`input[name="password"]`), "alice-password"),
			chromedp.Click(chromedp.CSS(`button[type="submit"]`)),
			chromedp.WaitReady(chromedp.CSS(`input[name="approved_scopes"]`)),
			chromedp.Submit(chromedp.CSS(`input[name="approved_scopes"]`)),
			chromedp.WaitVisible(chromedp.CSS(`#home`)),
		); err != nil {
			href, body := spaDump(ctx)
			mu.Lock()
			defer mu.Unlock()
			return fmt.Errorf("%w; callback received %v; at %q with body:\n%s", err, posted, href, body)
		}
		return nil
	}
	for attempt := 1; attempt <= 2; attempt++ {
		if err = drive(); err == nil {
			break
		}
		t.Logf("attempt %d/2 failed: %v", attempt, err)
	}
	if err != nil {
		t.Fatalf("browser walkthrough: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if posted.Get("code") == "" || posted.Get("state") != "bv-state" {
		t.Errorf("callback received %v, want a code and the request's state", posted)
	}
}
