package op_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// The redirect to the interaction page spells the issuer path the way the
// discovery document does, and leads to the page.
func TestAuthorize_RedirectsUnderTheConfiguredIssuerPath(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ path, mount, want string }{
		"no path":         {"", "/oidc", "/oidc/interaction/"},
		"plain":           {"/tenant", "/oidc", "/tenant/oidc/interaction/"},
		"root mount":      {"/tenant", "/", "/tenant/interaction/"},
		"escaped quote":   {"/a%22b", "/oidc", "/a%22b/oidc/interaction/"},
		"escaped letters": {"/%E6%97%A5", "/oidc", "/%E6%97%A5/oidc/interaction/"},
		"lower-case hex":  {"/%5b%7ea", "/oidc", "/%5b%7ea/oidc/interaction/"},
		"raw quote":       {`/a"b`, "/oidc", `/a"b/oidc/interaction/`},
		// net/http escapes what a header cannot carry.
		"raw letters": {"/日", "/oidc", "/%e6%97%a5/oidc/interaction/"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tk := testkit.NewProvider(t, testkit.WithIssuer("https://idp.example.com"+tc.path),
				testkit.WithOptions(op.WithMountPrefix(tc.mount)))
			const redirectURI = "https://rp.example.com/cb"
			tk.RegisterClient(t, testkit.ClientFixture{
				ID: "app", RedirectURIs: []string{redirectURI}, Scopes: []string{"openid"},
				TokenEndpointAuthMethod: "none", PublicClient: true,
			})
			browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			auth := (&url.URL{Path: strings.TrimSuffix(decodedPath(t, tc.want), "interaction/") + "auth"}).EscapedPath()
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, tk.Server.URL+auth+"?"+url.Values{
				"client_id": {"app"}, "redirect_uri": {redirectURI}, "response_type": {"code"}, "scope": {"openid"},
				"state": {"s"}, "code_challenge_method": {"S256"},
				"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
			}.Encode(), http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := browser.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			location := resp.Header.Get("Location")
			if resp.StatusCode != http.StatusFound || !strings.HasPrefix(location, tc.want) {
				t.Fatalf("status %d, Location %q, want 302 under %q", resp.StatusCode, location, tc.want)
			}
			follow, err := http.NewRequestWithContext(context.Background(), http.MethodGet, tk.Server.URL+location, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range resp.Cookies() {
				follow.AddCookie(c)
			}
			page, err := browser.Do(follow)
			if err != nil {
				t.Fatal(err)
			}
			page.Body.Close()
			if page.StatusCode != http.StatusOK {
				t.Errorf("GET %s = %d, want 200", location, page.StatusCode)
			}
		})
	}
}

func decodedPath(t *testing.T, p string) string {
	t.Helper()
	decoded, err := url.PathUnescape(p)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
