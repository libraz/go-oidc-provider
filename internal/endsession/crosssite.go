package endsession

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/libraz/go-oidc-provider/internal/cookie"
	"github.com/libraz/go-oidc-provider/internal/csrf"
	"github.com/libraz/go-oidc-provider/internal/httpx"
)

// crossSitePOSTWithoutCookie reports whether r is a browser POST from
// another site that carries no session cookie. The cookie is SameSite=Lax,
// so its absence there says nothing about whether a session exists.
//
// Sec-Fetch-Site decides when the browser sends it; Origin is compared with
// the issuer otherwise, because [Deps.Origins] also lists client origins. A
// request with neither header is not from a browser page.
func crossSitePOSTWithoutCookie(r *http.Request, issuer string) bool {
	if r.Method != http.MethodPost {
		return false
	}
	if _, err := r.Cookie(cookie.SessionProfile.Name); err == nil {
		return false
	}
	if site := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); site != "" {
		return !strings.EqualFold(site, "same-origin") && !strings.EqualFold(site, "none")
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return false
	}
	got, err := csrf.CanonicalOrigin(origin)
	if err != nil {
		return true
	}
	own, err := csrf.CanonicalOrigin(issuer)
	return err != nil || got != own
}

// redirectToGET answers a POST with a 303 to the same endpoint carrying the
// same parameters. The browser follows it with a top-level GET, which does
// send the session cookie.
//
// When the query would exceed what GET accepts, id_token_hint is dropped and
// client_id names the client instead: the GET then asks the user to confirm.
func redirectToGET(w http.ResponseWriter, r *http.Request, f flow, values url.Values) {
	query := url.Values{}
	for _, name := range forwardedParams {
		if v := values.Get(name); v != "" {
			query.Set(name, v)
		}
	}
	encoded := query.Encode()
	if len(encoded) > maxQueryBytes {
		query.Del("id_token_hint")
		if id := confirmationClientID(f); id != "" {
			query.Set("client_id", id)
		}
		encoded = query.Encode()
	}
	if len(encoded) > maxQueryBytes {
		writeLogoutError(w, http.StatusRequestURITooLong, descRequestTooLarge)
		return
	}
	// Set directly: [http.Redirect] would resolve the relative reference
	// against the path the handler sees, which a prefix-rewriting proxy
	// makes different from the one the browser requested.
	target := formActionPath(r)
	if encoded != "" {
		target += "?" + encoded
	}
	httpx.StampNoStore(w)
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

// forwardedParams lists the parameters a relying party may send. The
// confirmation form's own fields are not among them.
//
//nolint:gochecknoglobals // closed enumeration; treated as a constant.
var forwardedParams = []string{
	"id_token_hint",
	"client_id",
	"post_logout_redirect_uri",
	"state",
	"logout_hint",
	"ui_locales",
	"logout_scope",
}
