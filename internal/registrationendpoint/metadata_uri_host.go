package registrationendpoint

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/displaytext"
	"github.com/libraz/go-oidc-provider/internal/httpx"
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

// validateURISyntax holds every URI member to RFC 3986 and to a host that
// reads the same everywhere, see [uriProblem]. A URI the member already stores
// passes.
func validateURISyntax(m ClientMetadata, stored *ClientMetadata) error {
	if stored == nil {
		stored = &ClientMetadata{}
	}
	kept := stored.uriMembers()
	for i, member := range m.uriMembers() {
		for _, raw := range member.values {
			problem := uriProblem(raw)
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

// uriProblem completes a sentence that starts with the member name, empty for
// a URI that may be registered. A value that does not parse is left to the
// member's own rule.
func uriProblem(raw string) string {
	u, err := url.Parse(raw) // decodes the host
	if err != nil {
		return ""
	}
	if displaytext.HasDirectionControl(u.Host) {
		return "host must not contain a direction control character"
	}
	if u.Host != "" && (u.Scheme == "https" || u.Scheme == "http") {
		if problem := webHostProblem(raw, u.Hostname()); problem != "" {
			return problem
		}
	}
	if !httpx.IsURI(raw) {
		return "must be a URI as RFC 3986 defines it: percent-encode every character outside ASCII and any space, quote, backslash or one of < > ^ ` { | }"
	}
	return ""
}

// webHostProblem admits a canonical IP literal, or ASCII labels that do not end
// in a number: a browser folds other characters and reads such a number as an
// IPv4 address, so the registered host is not the one it goes to.
func webHostProblem(raw, host string) string {
	if strings.Contains(host, ":") {
		if ip, err := netip.ParseAddr(host); err != nil || ip.Zone() != "" || ip.String() != host {
			return "host must be an IPv6 address in its canonical form, without a zone"
		}
		return ""
	}
	if strings.ContainsFunc(host, func(r rune) bool { return r >= utf8.RuneSelf }) {
		return "host must be ASCII; write it in its xn-- form"
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(host, "."), ".") {
		if label == "" || strings.Trim(label, hostLabelBytes) != "" {
			return "host must be labels of ASCII letters, digits, hyphens and underscores, separated by dots"
		}
	}
	if !authorize.SafeRedirectTarget(raw) {
		return "host ends in a number, so it must be an IPv4 address of four decimal numbers"
	}
	return ""
}

const hostLabelBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
