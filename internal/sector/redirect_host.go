package sector

import (
	"errors"
	"net/url"
	"strings"
)

// Outcomes of [RedirectHost] for redirect URIs that name no sector.
var (
	ErrNoRedirectHost      = errors.New("sector: no redirect_uri has a host")
	ErrRedirectHostsDiffer = errors.New("sector: redirect_uris span multiple hosts")
	ErrRedirectNotHTTPS    = errors.New("sector: a redirect_uri is not https")
)

// Of returns the sector an admitted client's pairwise subjects are derived
// from (OIDC Core 1.0 §8.1): the host of its sector_identifier_uri, or
// [RedirectHost] without one.
func Of(sectorIdentifierURI string, redirectURIs []string) (string, error) {
	if sectorIdentifierURI == "" {
		return RedirectHost(redirectURIs)
	}
	return RedirectHost([]string{sectorIdentifierURI})
}

// Proven returns nil when a client's metadata shows control of its pairwise
// sector: a sector_identifier_uri, whose document the OP checks at
// registration, or redirect URIs that satisfy [HTTPSRedirectHost].
func Proven(sectorIdentifierURI string, redirectURIs []string) error {
	if sectorIdentifierURI != "" {
		return nil
	}
	_, err := HTTPSRedirectHost(redirectURIs)
	return err
}

// HTTPSRedirectHost is [RedirectHost] for admitting a client: it also
// requires every redirect URI to be https. Any other scheme proves no
// control of the host it names, so such a client could claim the sector,
// and with it the pairwise subjects, of the site at that host.
func HTTPSRedirectHost(redirectURIs []string) (string, error) {
	for _, raw := range redirectURIs {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return "", ErrRedirectNotHTTPS
		}
	}
	return RedirectHost(redirectURIs)
}

// RedirectHost returns the sector of an admitted client without a
// sector_identifier_uri (OIDC Core 1.0 §8.1): the one host its redirect URIs
// share, lower-cased and without the port. URIs without a host do not count,
// and the scheme is not checked: that is [HTTPSRedirectHost]'s rule, so a
// client admitted earlier keeps its subjects.
func RedirectHost(redirectURIs []string) (string, error) {
	host := ""
	for _, raw := range redirectURIs {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		switch h := strings.ToLower(u.Hostname()); host {
		case "":
			host = h
		case h:
		default:
			return "", ErrRedirectHostsDiffer
		}
	}
	if host == "" {
		return "", ErrNoRedirectHost
	}
	return host, nil
}
