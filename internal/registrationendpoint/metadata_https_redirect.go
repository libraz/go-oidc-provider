package registrationendpoint

import (
	"net/url"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/authorize"
)

// validateHTTPSRedirects refuses an http redirect URI of a client that is
// not native (FAPI 2.0 Security Profile §5.3.2.2 item 8);
// [validateRedirectURIs] holds the native ones to loopback. A URI the stored
// record already carries for a non-native client passes, because
// /authorize and /par refuse it anyway.
func validateHTTPSRedirects(m ClientMetadata, stored *ClientMetadata) error {
	if authorize.IsNative(m.ApplicationType) {
		return nil
	}
	var kept []string
	if stored != nil && !authorize.IsNative(stored.ApplicationType) {
		kept = stored.RedirectURIs
	}
	for _, raw := range m.RedirectURIs {
		if u, err := url.Parse(raw); err == nil && u.Scheme == "http" && !slices.Contains(kept, raw) {
			return errInvalidRedirectURI("redirect_uri must use https under the active profile; http is accepted only for an application_type=native client on a loopback address, or for local development with op.WithAllowLocalhostRedirectURIs()")
		}
	}
	return nil
}
