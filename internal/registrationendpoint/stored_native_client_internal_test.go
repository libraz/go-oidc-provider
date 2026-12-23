package registrationendpoint

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestStoredApplicationType_ReadLikeAuthorize pins that registration takes a
// stored value for native exactly when /authorize does.
func TestStoredApplicationType_ReadLikeAuthorize(t *testing.T) {
	t.Parallel()

	const loopback = "http://127.0.0.1/cb"
	for value, native := range map[string]bool{
		"native": true, "Native": true, "NATIVE": true,
		"": false, "web": false, "Web": false, "service": false, "native\t": false,
	} {
		m := ClientMetadata{ApplicationType: value, RedirectURIs: []string{loopback}}
		for reader, got := range map[string]bool{
			"any loopback port at /authorize": authorize.LoopbackURIMatches(&store.Client{ApplicationType: value}, loopback, "http://127.0.0.1:4711/cb"),
			"any loopback port":               redirectURIRules(value, false).anyLoopbackPort,
			"custom scheme":                   validateRedirectURI("com.example.app:/cb", value, false, false, false) == nil,
			"custom scheme after logout":      validatePostLogoutRedirectURI("com.example.app:/cb", value, false, false) == nil,
			"http under the FAPI rule":        validateHTTPSRedirects(m, nil) == nil,
			"http not kept from a web client": validateHTTPSRedirects(ClientMetadata{ApplicationType: "web", RedirectURIs: m.RedirectURIs}, &m) != nil,
		} {
			if got != native {
				t.Errorf("application_type %q, %s: native = %t, want %t", value, reader, got, native)
			}
		}
	}
}
