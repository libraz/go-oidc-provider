package registrationendpoint

import (
	"slices"

	"github.com/libraz/go-oidc-provider/internal/weburi"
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

// validateURISyntax holds every URI member to [weburi.Problem]. A URI the
// member already stores passes.
func validateURISyntax(m ClientMetadata, stored *ClientMetadata) error {
	if stored == nil {
		stored = &ClientMetadata{}
	}
	kept := stored.uriMembers()
	for i, member := range m.uriMembers() {
		for _, raw := range member.values {
			problem := weburi.Problem(raw)
			if problem == "" || slices.Contains(kept[i].values, raw) {
				continue
			}
			if member.name == memberRedirectURIs {
				return errInvalidRedirectURI(member.name + " " + problem)
			}
			return errInvalidClientMetadata(member.name + " " + problem)
		}
	}
	return nil
}
