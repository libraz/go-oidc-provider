package registrationendpoint

import (
	"net/url"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/displaytext"
)

// uriMembers lists every member that holds URIs, a single one as one value.
func (m *ClientMetadata) uriMembers() []listMember {
	return []listMember{
		{memberRedirectURIs, m.RedirectURIs},
		{"post_logout_redirect_uris", m.PostLogoutRedirectURIs},
		{"request_uris", m.RequestURIs},
		{"client_uri", []string{m.ClientURI}},
		{"logo_uri", []string{m.LogoURI}},
		{"policy_uri", []string{m.PolicyURI}},
		{"tos_uri", []string{m.TosURI}},
		{"jwks_uri", []string{m.JWKsURI}},
		{"sector_identifier_uri", []string{m.SectorIdentifierURI}},
		{"initiate_login_uri", []string{m.InitiateLoginURI}},
		{"backchannel_logout_uri", []string{m.BackchannelLogoutURI}},
	}
}

const memberRedirectURIs = "redirect_uris"

// validateURIHosts refuses a URI whose host holds an explicit direction
// control, raw or percent-encoded: no host name can, and it makes the host
// read as another one. A URI the member already stores passes.
func validateURIHosts(m ClientMetadata, stored *ClientMetadata) error {
	if stored == nil {
		stored = &ClientMetadata{}
	}
	kept := stored.uriMembers()
	for i, member := range m.uriMembers() {
		for _, raw := range member.values {
			u, err := url.Parse(raw) // decodes the host
			if err != nil || !displaytext.HasDirectionControl(u.Host) || slices.Contains(kept[i].values, raw) {
				continue
			}
			if member.name == memberRedirectURIs {
				return errInvalidRedirectURI("redirect_uris host must not contain a direction control character")
			}
			return errDirectionControlInHost(member.name)
		}
	}
	return nil
}

func errDirectionControlInHost(name string) error {
	return errInvalidClientMetadata(name + " host must not contain a direction control character")
}
