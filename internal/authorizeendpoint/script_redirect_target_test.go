package authorizeendpoint_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestAuthorize_ScriptRedirectTargetIsNeverRendered registers a client
// whose store entry carries a script-scheme redirect_uri, as an embedder's
// own ClientStore might return it. Every response mode must refuse the
// request on an OP page: no redirect and no form posting to the target.
// prompt=none makes an accepted request answer at once.
//
// Tracks: GHSA-8ww5-r5jp-fv6r, GHSA-gp2m-377p-m4j3, GHSA-v7p7-787j-8hcm
// (a script-scheme redirect_uri ran on the authorization server's origin)
func TestAuthorize_ScriptRedirectTargetIsNeverRendered(t *testing.T) {
	t.Parallel()

	h := newJARMHarness(t)
	for scheme, target := range map[string]string{
		"javascript": "javascript:alert(document.domain)//marker",
		"data":       "data:text/html,marker",
		"vbscript":   "vbscript:msgbox(marker)",
	} {
		rp := h.tk.RegisterClient(t, testkit.ClientFixture{
			ID:                      "rp-" + scheme,
			RedirectURIs:            []string{target},
			Scopes:                  []string{"openid", "profile", "email"},
			TokenEndpointAuthMethod: "none",
			PublicClient:            true,
		})
		for _, mode := range []string{"query", "form_post", "query.jwt", "fragment.jwt", "form_post.jwt"} {
			t.Run(scheme+"/"+mode, func(t *testing.T) {
				t.Parallel()
				values := jarmAuthorizeValues(rp.ID, target, mode)
				values.Set("prompt", "none")
				resp, err := newGet(h.tk.Server.URL + "/oidc/auth?" + values.Encode()).Do(h.httpClient)
				if err != nil {
					t.Fatalf("GET /authorize: %v", err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("read body: %v", err)
				}
				if resp.StatusCode != http.StatusBadRequest {
					t.Errorf("status=%d want 400", resp.StatusCode)
				}
				if loc := resp.Header.Get("Location"); loc != "" {
					t.Errorf("Location=%q want none", loc)
				}
				if strings.Contains(string(body), "marker") {
					t.Errorf("response carries the script target: %s", body)
				}
			})
		}
	}
}
