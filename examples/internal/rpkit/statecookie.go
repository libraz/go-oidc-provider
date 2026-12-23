//go:build example

package rpkit

import (
	"crypto/subtle"
	"net/http"
	"net/url"
)

// stateCookiePrefix names the per-attempt cookie, one per state so that
// two tabs can sign in side by side.
const (
	stateCookiePrefix = "rp_state_"
	stateCookieMaxAge = 600 // seconds
)

// setStateCookie binds state to the browser starting the flow, so a
// callback URL minted by someone else is refused (RFC 6749 §10.12).
func setStateCookie(w http.ResponseWriter, redirectURL, state string) {
	http.SetCookie(w, stateCookie(redirectURL, state, state, stateCookieMaxAge))
}

// takeStateCookie reports whether this browser started the flow for state,
// and clears the cookie when it did.
func takeStateCookie(w http.ResponseWriter, r *http.Request, redirectURL, state string) bool {
	c, err := r.Cookie(stateCookiePrefix + state)
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		return false
	}
	http.SetCookie(w, stateCookie(redirectURL, state, "", -1))
	return true
}

func stateCookie(redirectURL, state, value string, maxAge int) *http.Cookie {
	path, secure := "/", false
	if u, err := url.Parse(redirectURL); err == nil {
		secure = u.Scheme == "https"
		if u.Path != "" {
			path = u.Path
		}
	}
	//nolint:gosec // G124: Secure follows the redirect URL's scheme; the loopback demo is plain HTTP.
	return &http.Cookie{
		Name:     stateCookiePrefix + state,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}
