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
)

// RedirectHost returns the sector of a client without a
// sector_identifier_uri (OIDC Core 1.0 §8.1): the one host its redirect URIs
// share, lower-cased and without the port. A URI without a host, such as a
// private-use scheme, does not count.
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
