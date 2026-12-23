//go:build apiverify

package apiverify

import (
	"net/http"
	"strings"
	"testing"
)

// 11's deliverable is the consent template, which a user only reaches
// after signing in, so the probe signs in and asserts on the page behind
// the password prompt.
func TestExample11CustomConsentUI(t *testing.T) {
	const base = "http://127.0.0.1:8080"
	p := buildAndStart(t, "../../11-custom-consent-ui")
	defer p.kill()
	authorize := discoveryEndpointPath(t, waitDiscovery(t, p, base), "authorization_endpoint")

	params := authorizeParams("demo-rp", "http://localhost:8081/callback", "openid profile email")
	params.Set("ui_locales", "ja")
	b := newBrowser(t, base)
	page, ok := b.interactionPageAt(base + authorize + "?" + params.Encode())
	if !ok || !strings.Contains(page, `name="password"`) {
		t.Fatalf("/authorize did not present the password prompt:\n%s", page)
	}

	contentType, body, headers := htmlSubmitter{}.submit(t, page, exampleUser{username: "demo", password: "demo-password"})
	status, header, page := b.do(http.MethodPost, b.pageURL, contentType, body, headers)
	if status >= 300 && status < 400 {
		page, _ = b.interactionPageAt(header.Get("Location"))
	}
	for _, want := range []string{"requests access", `name="approved_scopes"`, `<html lang="ja">`} {
		if !strings.Contains(page, want) {
			t.Errorf("consent page missing %q (status %d):\n%s", want, status, page)
		}
	}
}
