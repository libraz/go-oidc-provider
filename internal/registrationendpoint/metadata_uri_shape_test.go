//nolint:testpackage // drives the shared validator behind every URI member.
package registrationendpoint

import (
	"strings"
	"testing"
)

// TestMetadataURIs_ShareOneShape holds every single-URL and URL-list member
// to the same fragment and port rules.
func TestMetadataURIs_ShareOneShape(t *testing.T) {
	t.Parallel()
	fields := map[string]func(*ClientMetadata, string){
		"redirect_uris":             func(m *ClientMetadata, u string) { m.RedirectURIs = []string{u} },
		"post_logout_redirect_uris": func(m *ClientMetadata, u string) { m.PostLogoutRedirectURIs = []string{u} },
		"jwks_uri":                  func(m *ClientMetadata, u string) { m.JWKsURI = u },
		"logo_uri":                  func(m *ClientMetadata, u string) { m.LogoURI = u },
		"client_uri":                func(m *ClientMetadata, u string) { m.ClientURI = u },
		"policy_uri":                func(m *ClientMetadata, u string) { m.PolicyURI = u },
		"tos_uri":                   func(m *ClientMetadata, u string) { m.TosURI = u },
		"initiate_login_uri":        func(m *ClientMetadata, u string) { m.InitiateLoginURI = u },
		"backchannel_logout_uri":    func(m *ClientMetadata, u string) { m.BackchannelLogoutURI = u },
		"sector_identifier_uri":     func(m *ClientMetadata, u string) { m.SectorIdentifierURI = u },
	}
	for field, set := range fields {
		for raw, admit := range map[string]bool{
			"https://rp.example.com/x":       true,
			"https://rp.example.com:1/x":     true,
			"https://rp.example.com:65535/x": true,
			"https://rp.example.com/x#":      false,
			"https://rp.example.com/x#f":     false,
			"https://rp.example.com:0/x":     false,
			"https://rp.example.com:65536/x": false,
			"https://rp.example.com:99999/x": false,
		} {
			t.Run(field+" "+raw, func(t *testing.T) {
				t.Parallel()
				m := ClientMetadata{RedirectURIs: []string{"https://rp.example.com/cb"}, ApplicationType: "web"}
				set(&m, raw)
				err := uriShapeError(m)
				if (err == nil) != admit {
					t.Fatalf("err = %v, want admitted = %t", err, admit)
				}
				if err != nil && !strings.Contains(err.Error(), "fragment") && !strings.Contains(err.Error(), "port") {
					t.Errorf("err = %v, want the broken rule named", err)
				}
			})
		}
	}
	m := ClientMetadata{RequestURIs: []string{"https://rp.example.com/request.jwt#sha256"}}
	if err := validateMetadataURIs(m, false); err != nil {
		t.Errorf("request_uris with a hash fragment: %v", err)
	}
	m.RequestURIs = []string{"https://rp.example.com:0/request.jwt"}
	if err := validateMetadataURIs(m, false); err == nil {
		t.Error("request_uris with port 0 accepted")
	}
}

func uriShapeError(m ClientMetadata) error {
	if err := validateRedirectURIs(m.RedirectURIs, m.ApplicationType, false, false, false); err != nil {
		return err
	}
	if err := validatePostLogoutRedirectURIs(m.PostLogoutRedirectURIs, m.ApplicationType, false, false); err != nil {
		return err
	}
	return validateMetadataURIs(m, false)
}
