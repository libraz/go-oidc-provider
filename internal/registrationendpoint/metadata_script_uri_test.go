//nolint:testpackage // exercises the shared validators registration, update and metadata documents all run.
package registrationendpoint

import "testing"

// TestMetadata_RefusesScriptAndRelativeTargets covers every metadata URI
// that later becomes a redirect or a link target.
func TestMetadata_RefusesScriptAndRelativeTargets(t *testing.T) {
	t.Parallel()

	link := func(set func(*ClientMetadata, string)) func(string) error {
		return func(raw string) error {
			var m ClientMetadata
			set(&m, raw)
			return validateMetadataURIs(m, false)
		}
	}
	fields := map[string]func(string) error{
		"client_uri":         link(func(m *ClientMetadata, v string) { m.ClientURI = v }),
		"logo_uri":           link(func(m *ClientMetadata, v string) { m.LogoURI = v }),
		"policy_uri":         link(func(m *ClientMetadata, v string) { m.PolicyURI = v }),
		"tos_uri":            link(func(m *ClientMetadata, v string) { m.TosURI = v }),
		"initiate_login_uri": link(func(m *ClientMetadata, v string) { m.InitiateLoginURI = v }),
	}
	for _, appType := range []string{"web", applicationTypeNative} {
		fields["redirect_uris/"+appType] = func(raw string) error {
			return validateRedirectURIs([]string{raw}, appType, false, true, false)
		}
		fields["post_logout_redirect_uris/"+appType] = func(raw string) error {
			return validatePostLogoutRedirectURIs([]string{raw}, appType, true, false)
		}
	}
	for name, validate := range fields {
		for _, raw := range []string{
			"javascript:alert(1)", "JavaScript://rp.example.com/%0Aalert(1)", "java\nscript:alert(1)",
			" javascript:alert(1)", "data:text/html,x", "vbscript:msgbox(1)", "//rp.example.com/cb", "/cb",
		} {
			if err := validate(raw); err == nil {
				t.Errorf("%s: %q accepted", name, raw)
			}
		}
		if err := validate("https://rp.example.com/x"); err != nil {
			t.Errorf("%s: https refused: %v", name, err)
		}
	}
}
