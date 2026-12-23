package endsession

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/libraz/go-oidc-provider/internal/cookie"
	"github.com/libraz/go-oidc-provider/internal/csrf"
	"github.com/libraz/go-oidc-provider/internal/httpx"
)

// answerWithheldCookie handles a request whose missing session cookie proves
// nothing: the cookie is SameSite=Lax, so a browser leaves it out of a POST
// from another site and out of a load inside a frame there. It reports
// whether it wrote the response.
//
// The POST continues as a top-level GET, which carries the cookie. A GET that
// is not a top-level navigation is refused: no redirect would change what the
// browser sends.
func answerWithheldCookie(w http.ResponseWriter, r *http.Request, deps Deps, f flow, values url.Values) bool {
	if !cookieMayBeWithheld(r, deps.Issuer) {
		return false
	}
	if r.Method == http.MethodPost {
		redirectToGET(w, r, f, values)
	} else {
		writeLogoutError(w, http.StatusBadRequest, descNotTopLevel)
	}
	return true
}

// cookieMayBeWithheld reports whether r lacks the session cookie for a reason
// other than there being none.
//
// A browser sends a SameSite=Lax cookie on a request its own site makes and on
// a top-level GET. A frame may sit inside another site's page whatever site
// loads it, so it never proves anything. Without Fetch Metadata only a POST's
// Origin tells: it is compared with the issuer, because [Deps.Origins] also
// lists client origins.
func cookieMayBeWithheld(r *http.Request, issuer string) bool {
	if _, err := r.Cookie(cookie.SessionProfile.Name); err == nil {
		return false
	}
	get := r.Method != http.MethodPost
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))) {
	case "iframe", "frame", "embed", "object", "fencedframe":
		return true
	case "", "document":
		if get {
			return false
		}
	}
	if site := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); site != "" {
		return strings.EqualFold(site, "cross-site")
	}
	if get {
		return true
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
