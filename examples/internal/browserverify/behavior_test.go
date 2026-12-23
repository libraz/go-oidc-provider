//go:build browserverify

package browserverify

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// These tests cover e2e-specific perspectives that a single happy-path
// round-trip cannot: behaviour that only emerges across multiple requests
// in one real browser session. They drive 01-minimal because they exercise
// OP/library session behaviour, not example-specific features.

// htmlState reports which default-HTML-driver page the browser is on, so a
// multi-leg flow can tell an SSO-reused authorize (straight to consent or
// /me) from one that re-prompts for a password.
func htmlState(ctx context.Context) string {
	const js = `(function () {
  if (location.href.indexOf('/me') >= 0) return 'me';
  if (document.querySelector('input[name="approved_scopes"]')) return 'consent';
  if (document.querySelector('input[name="username"]')) return 'password';
  return 'wait';
})()`
	s, err := chromedp.Run(ctx, chromedp.Evaluate[string](js))
	if err != nil {
		return "wait"
	}
	return s
}

// htmlLogin drives one full default-HTML-driver login (password → consent →
// /me) on an existing browser context.
func htmlLogin(ctx context.Context, spec exampleSpec) error {
	if err := chromedp.Do(ctx,
		chromedp.Navigate(defaultRPBase+"/"),
		chromedp.Click(chromedp.CSS(`a[href="/login"]`)),
		chromedp.WaitVisible(chromedp.CSS(`input[name="username"]`)),
		chromedp.SendKeys(chromedp.CSS(`input[name="username"]`), spec.username),
		chromedp.SendKeys(chromedp.CSS(`input[name="password"]`), spec.password),
		chromedp.Click(chromedp.CSS(`button[type="submit"]`)),
		chromedp.WaitReady(chromedp.CSS(`input[name="approved_scopes"]`)),
		chromedp.Submit(chromedp.CSS(`input[name="approved_scopes"]`)),
	); err != nil {
		return err
	}
	return waitURLContains(ctx, "/me")
}

// TestBehavior01MinimalSSO verifies the OP's authentication session is
// reused: after one full login, a second authorization in the same browser
// must NOT re-prompt for a password. This is genuinely e2e — it depends on
// the real browser carrying the OP's __Host- session cookie across a fresh
// top-level navigation, which a single httptest round-trip never exercises.
func TestBehavior01MinimalSSO(t *testing.T) {
	chrome := requireChrome(t)
	executedBrowserCases.Add(1)
	spec := exampleSpec{dir: "../../01-minimal", username: "demo", password: "demo", wantSub: "demo-user"}

	stop, _ := startExample(t, spec.dir)
	defer stop()
	waitForReady(t, defaultRPBase+"/")

	ctx, cancel := newBrowserCtx(chrome)
	defer cancel()

	if err := htmlLogin(ctx, spec); err != nil {
		t.Fatalf("initial login: %v", err)
	}

	// Second authorization: navigate to the RP's /login link target directly.
	// A click on the index page reloaded from /me can land before the link
	// is live and leave the browser on "/" with no navigation.
	if err := chromedp.Do(ctx, chromedp.Navigate(defaultRPBase+"/login")); err != nil {
		t.Fatalf("second authorize start: %v", err)
	}

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		switch htmlState(ctx) {
		case "me":
			return // reused the session and reached /me without a password
		case "consent":
			// Session reused; consent may be re-shown — approve and finish.
			if err := chromedp.Do(ctx, chromedp.Submit(chromedp.CSS(`input[name="approved_scopes"]`))); err != nil {
				t.Fatalf("second authorize consent: %v", err)
			}
			// Submitting starts a navigation, and until it lands the
			// browser still shows the consent form. Without this wait the
			// loop reads the outgoing document and submits the same page
			// again, whose form is by then detached — which is why this
			// case used to spin to the deadline rather than fail on the
			// page that actually went wrong.
			if err := awaitHTMLStateChange(ctx, "consent"); err != nil {
				t.Fatalf("second authorize consent: %v", err)
			}
		case "password":
			t.Fatal("SSO failed: the second authorization re-prompted for a password despite an active session")
		case "wait":
			time.Sleep(150 * time.Millisecond)
		}
	}
	href, body := spaDump(ctx)
	t.Fatalf("timeout waiting for the second authorization to complete; at %q with body:\n%s", href, body)
}

// awaitHTMLStateChange blocks until the browser shows something other than
// the page just answered, so a caller cannot act twice on one document.
func awaitHTMLStateChange(ctx context.Context, answered string) error {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if htmlState(ctx) != answered {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	href, body := spaDump(ctx)
	return fmt.Errorf("the %s page did not advance; at %q with body:\n%s", answered, href, body)
}

// TestBehavior01MinimalLogout submits a logout form from a page on another
// site and confirms the sign-out. Only a real browser withholds the OP's
// SameSite=Lax session cookie from that POST and sends it on the GET the OP
// answers with, so only here does the confirmation page prove it saw the
// session. localhost and 127.0.0.1 are different sites.
func TestBehavior01MinimalLogout(t *testing.T) {
	chrome := requireChrome(t)
	executedBrowserCases.Add(1)
	spec := exampleSpec{dir: "../../01-minimal", username: "demo", password: "demo", wantSub: "demo-user"}

	stop, _ := startExample(t, spec.dir)
	defer stop()
	waitForReady(t, defaultRPBase+"/")

	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html><form method="post" action="%s/oidc/end_session"><button id="logout">Sign out</button></form>`, defaultOPIssuer)
	}))
	defer rp.Close()
	rpURL := strings.Replace(rp.URL, "127.0.0.1", "localhost", 1)

	ctx, cancel := newBrowserCtx(chrome)
	defer cancel()
	if err := htmlLogin(ctx, spec); err != nil {
		t.Fatalf("login: %v", err)
	}

	if err := chromedp.Do(ctx,
		chromedp.Navigate(rpURL),
		chromedp.Click(chromedp.CSS("#logout")),
		chromedp.WaitReady(chromedp.CSS(`input[name="chooser_group_id"]`)),
	); err != nil {
		href, body := spaDump(ctx)
		t.Fatalf("cross-site logout form: %v; at %q with body:\n%s", err, href, body)
	}
	group, err := chromedp.Run(ctx, chromedp.Value(chromedp.CSS(`input[name="chooser_group_id"]`), chromedp.NodeReady))
	if err != nil {
		t.Fatalf("read the confirmation form: %v", err)
	}
	if group == "" {
		t.Fatal("the confirmation page did not see the session")
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(chromedp.CSS(`button[type="submit"]`)),
		chromedp.WaitNotPresent(chromedp.CSS(`input[name="chooser_group_id"]`)),
		chromedp.Navigate(defaultRPBase+"/login"),
		chromedp.WaitVisible(chromedp.CSS(`input[name="password"]`)),
	); err != nil {
		href, body := spaDump(ctx)
		t.Fatalf("a login after the sign-out does not ask for the password: %v; at %q with body:\n%s", err, href, body)
	}
}
