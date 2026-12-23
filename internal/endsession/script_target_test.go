package endsession_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestHandler_PostLogoutScriptTargetIsNeverEmitted seeds the client record
// with a target the browser would execute, one that is not absolute, or one
// without a host, which the browser would take from the path, as
// an embedder's own ClientStore might return it. Logout ends on the OP's
// signed-out page.
func TestHandler_PostLogoutScriptTargetIsNeverEmitted(t *testing.T) {
	t.Parallel()

	for name, target := range map[string]string{
		"javascript":        "javascript:alert(document.domain)//marker",
		"javascript casing": "JavaScript://rp.example.com/%0Aalert(1)//marker",
		"data":              "data:text/html,marker",
		"vbscript":          "vbscript:msgbox(1)//marker",
		"scheme relative":   "//marker.example.com/bye",
		"path only":         "/marker",
		"empty host":        "https:///marker.example.com/cb",
		"one slash":         "https:/marker.example.com/cb",
		"no slash":          "https:marker.example.com/cb",
	} {
		for _, state := range []string{"", "x"} {
			t.Run(name+"/state="+state, func(t *testing.T) {
				t.Parallel()
				h := newHarness(t)
				const id = "client-script-postlogout"
				if err := h.store.RegisterClient(context.Background(), &store.Client{
					ID:                      id,
					RedirectURIs:            []string{"https://rp.example.com/cb"},
					PostLogoutRedirectURIs:  []string{target},
					GrantTypes:              []string{"authorization_code"},
					ResponseTypes:           []string{"code"},
					Scopes:                  []string{"openid"},
					TokenEndpointAuthMethod: "client_secret_basic",
				}); err != nil {
					t.Fatalf("RegisterClient: %v", err)
				}
				v := url.Values{
					"id_token_hint":            {h.signIDToken(t, func(c map[string]any) { c["aud"] = id })},
					"post_logout_redirect_uri": {target},
				}
				if state != "" {
					v.Set("state", state)
				}
				resp := h.doGET(t, v, "")
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("read body: %v", err)
				}
				if loc := resp.Header.Get("Location"); loc != "" {
					t.Errorf("Location=%q want none", loc)
				}
				if resp.StatusCode != http.StatusOK {
					t.Errorf("status=%d want 200", resp.StatusCode)
				}
				if strings.Contains(string(body), "marker") {
					t.Errorf("page carries the target: %s", body)
				}
			})
		}
	}
}
