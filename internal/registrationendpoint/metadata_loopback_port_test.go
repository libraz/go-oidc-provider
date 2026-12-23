//nolint:testpackage // drives the shared validator through each entry point.
package registrationendpoint

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestLoopbackPortZero_FollowsTheMatcher admits port 0 exactly where the
// authorize and end_session matcher accepts any port for the client.
func TestLoopbackPortZero_FollowsTheMatcher(t *testing.T) {
	t.Parallel()
	for _, uri := range []string{
		"http://127.0.0.1:0/cb", "http://[::1]:0/cb", "http://localhost:0/cb",
		"https://rp.example.com:0/cb", "https://127.0.0.1:0/cb",
	} {
		for _, appType := range []string{"native", "web"} {
			for _, public := range []bool{true, false} {
				client := &store.Client{ApplicationType: appType, PublicClient: public}
				want := authorize.LoopbackURIMatches(client, uri, strings.Replace(uri, ":0", ":53111", 1))
				if err := validateRedirectURIs([]string{uri}, appType, false, true, public); (err == nil) != want {
					t.Errorf("redirect_uri %s, %s, public=%t: err = %v, want admitted = %t", uri, appType, public, err, want)
				}
				if err := validatePostLogoutRedirectURIs([]string{uri}, appType, true, public); (err == nil) != want {
					t.Errorf("post_logout_redirect_uri %s, %s, public=%t: err = %v, want admitted = %t", uri, appType, public, err, want)
				}
			}
		}
	}
	const tooHigh = "http://127.0.0.1:65536/cb"
	if err := validateRedirectURIs([]string{tooHigh}, "native", false, false, true); err == nil {
		t.Errorf("%s accepted", tooHigh)
	}
	if err := validatePostLogoutRedirectURIs([]string{tooHigh}, "native", false, true); err == nil {
		t.Errorf("%s accepted for post_logout_redirect_uris", tooHigh)
	}
}

// TestLoopbackPortZero_SeedsAndDocuments admits port 0 outside /register.
func TestLoopbackPortZero_SeedsAndDocuments(t *testing.T) {
	t.Parallel()
	uris := []string{"http://127.0.0.1:0/cb"}
	seed := store.Client{
		ID: "native", RedirectURIs: uris, PostLogoutRedirectURIs: uris, ApplicationType: "native",
		TokenEndpointAuthMethod: "none", PublicClient: true,
		GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"}, Source: store.ClientSourceStatic,
	}
	opts := StaticClientValidationOptions{AllowedGrantTypes: []string{"authorization_code"}, AllowedResponseTypes: []string{"code"}}
	if err := ValidateStaticClient(seed, opts); err != nil {
		t.Errorf("static seed: %v", err)
	}
	doc := documentJSON(t, map[string]any{"redirect_uris": uris, "post_logout_redirect_uris": uris, "application_type": "native"})
	if _, err := ValidateClientMetadataDocument(doc, testDocumentURL, MetadataDocumentOptions{}); err != nil {
		t.Errorf("metadata document: %v", err)
	}
}
