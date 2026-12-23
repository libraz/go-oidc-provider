package authorizeendpoint

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// errBadQValue signals a malformed q-value in an Accept header. The
// caller's contract is to fall back to the default (q=1) so a single
// bad entry does not poison the rest of the negotiation.
var errBadQValue = errors.New("authorizeendpoint: malformed q-value")

// Causes of the internal failures that have no error value of their own.
var (
	errEmptyStep        = errors.New("authorizeendpoint: the orchestrator returned an empty step")
	errInvalidIntent    = errors.New("authorizeendpoint: the completion intent is missing or of another version")
	errJARMUnconfigured = errors.New("authorizeendpoint: a JARM response mode without a JARM signer")
	errNoAuthn          = errors.New("authorizeendpoint: no authentication orchestrator is configured")
	errNoSilentGrant    = errors.New("authorizeendpoint: no session or grant for a silent authorization")
)

// OAuth wire codes the /authorize and /interaction handlers emit
// directly. The list is closed; ad-hoc codes are forbidden so the
// discoverable error surface stays auditable. Codes the endpoint emits
// through another package's catalogue are absent so there is exactly one
// definition of each: the request-gate codes — RFC 9396 §5's
// "invalid_authorization_details" among them — come from
// internal/authorize's sentinels, whose Code
// [validateRequestExtensions] renders verbatim.
const (
	errInvalidRequest           = endpointsupport.ErrInvalidRequest
	errLoginRequired            = "login_required"
	errConsentRequired          = "consent_required"
	errInteractionRequired      = "interaction_required"
	errAccessDenied             = "access_denied"
	errAccountSelectionRequired = "account_selection_required"
	errServerError              = endpointsupport.ErrServerError
	errUnsupportedResponseType  = "unsupported_response_type"
	errUnsupportedResponseMode  = "unsupported_response_mode"
	errInvalidScope             = "invalid_scope"
	errInvalidRequestObject     = "invalid_request_object"
	errInvalidRequestURI        = "invalid_request_uri"
	// errInvalidGrant is the OAuth wire code the Grant Management draft
	// returns when a grant_management_action references a grant_id the
	// authenticated client does not own.
	errInvalidGrant = "invalid_grant"
	// errUnmetAuthenticationRequirements is the OIDC wire code for
	// "the authentication that ran cannot satisfy the authentication
	// context the request required". The OP emits it when the resolved
	// acr fails an acr the request marked essential (OIDC Core 1.0
	// §5.5.1.1); a voluntary request is instead served with the acr
	// claim omitted. Registered by the OpenID Connect Core Error Code
	// unmet_authentication_requirements 1.0 extension and referenced by
	// RFC 9470 §4 for the step-up case.
	errUnmetAuthenticationRequirements = "unmet_authentication_requirements"
)

// logServerError records the cause of a 500 on the embedder's logger. The
// error never reaches the wire; desc is the description the client sees.
func logServerError(r *http.Request, deps resolved, desc string, err error) {
	logger := deps.Logger
	if logger == nil {
		return
	}
	logger.LogAttrs(r.Context(), slog.LevelError, "authorize endpoint server error",
		slog.String("description", desc),
		slog.Any("error", err),
	)
}

// reportServerError logs err and raises endpoint.server_error for the
// failure deps carries; see [resolved.failing].
func reportServerError(r *http.Request, deps resolved, desc string, err error) {
	logServerError(r, deps, desc, err)
	endpointsupport.ReportServerError(r.Context(), deps.auditEmitter(), endpointsupport.ServerFault{
		Endpoint: deps.endpoint, Stage: deps.stage, ClientID: deps.failedClient, Spent: deps.spent, Err: err,
	})
}

// emitServerError reports err like [reportServerError] and sends
// server_error to the client. It is for a failure behind a trusted
// redirect_uri.
func emitServerError(w http.ResponseWriter, r *http.Request, deps resolved, req *authorize.Request, desc string, err error) {
	reportServerError(r, deps, desc, err)
	emitAuthorizeError(w, r, deps, req, errServerError, desc)
}

// renderServerError reports err like [reportServerError] and answers 500
// server_error with desc.
func renderServerError(w http.ResponseWriter, r *http.Request, deps resolved, desc string, err error) {
	desc = httpx.StripControls(desc)
	reportServerError(r, deps, desc, err)
	renderBrowserError(w, r, deps.Driver, http.StatusInternalServerError, errServerError, desc, "")
}

// renderJSONError writes an RFC 6749 §5.2-shaped envelope. It is the
// terminal fallback of [renderBrowserError] — every failure path that
// cannot redirect to the RP goes through the negotiating entry point, so
// this shape is what a client that did not ask for HTML receives, and
// what any client receives when no Driver can render the failure.
func renderJSONError(w http.ResponseWriter, status int, code, description string) {
	_ = httpx.WriteError(w, status, code, description)
}

// renderBrowserError is the content-negotiating counterpart to
// renderJSONError. When the request advertises text/html and the
// configured [interaction.Driver] satisfies [interaction.ErrorRenderer]
// the function delegates to RenderError so the embedder's UI layer
// (HTML or SPA) owns the rendered surface; otherwise it falls back to
// the canonical JSON envelope.
//
// state is the RP-supplied "state" parameter when one parsed cleanly
// before the failure; an empty string skips the field on the wire.
//
// Every failure path of both /authorize and /interaction/{uid} routes
// through here. Neither endpoint may assume its caller is a script: the
// browser navigates to /authorize directly, and a server-rendered Driver
// serves /interaction/{uid} as ordinary page loads and form posts, so a
// raw JSON envelope would surface to the user as unstyled text in the
// address bar's page. Content negotiation is what keeps the SPA
// contract intact at the same time — an XHR / fetch client that asks for
// application/json still gets the byte-identical envelope below.
func renderBrowserError(w http.ResponseWriter, r *http.Request, driver interaction.Driver, status int, code, description, state string) {
	stampCeremonyHeaders(w)
	httpx.StampNoStore(w)
	description = httpx.StripControls(description)
	if driver != nil && wantsHTMLResponse(r) {
		if er, ok := driver.(interaction.ErrorRenderer); ok {
			rw := &committingResponseWriter{ResponseWriter: w}
			err := er.RenderError(rw, r, interaction.ErrorPrompt{
				Code:        code,
				Description: description,
				State:       state,
				Status:      status,
			})
			// A renderer that failed after it started writing owns the
			// response; an envelope appended here would land inside its page.
			if err == nil || rw.committed {
				return
			}
		}
	}
	renderJSONError(w, status, code, description)
}

// wantsHTMLResponse reports whether the request's Accept header gives
// text/html priority over application/json. The check is deliberately
// coarse: any Accept that names text/html with a non-zero q-value and
// does not name application/json with a strictly higher q-value tips
// the response to HTML. An absent or "*/*"-only Accept stays on the
// JSON path so XHR / cURL / API clients keep their existing envelope.
func wantsHTMLResponse(r *http.Request) bool {
	if r == nil {
		return false
	}
	accept := r.Header.Get("Accept")
	if accept == "" {
		return false
	}
	htmlQ, htmlOK := acceptQuality(accept, "text/html")
	jsonQ, jsonOK := acceptQuality(accept, "application/json")
	if !htmlOK || htmlQ == 0 {
		return false
	}
	if jsonOK && jsonQ > htmlQ {
		return false
	}
	return true
}

// acceptQuality returns the q-value associated with the named media
// type in the Accept header, or 0/false when the type is absent. Only
// exact type/subtype matches count; "*/*" and "text/*" are ignored so
// a generic accept does not push a JSON-default endpoint into HTML.
func acceptQuality(accept, target string) (float64, bool) {
	for _, raw := range strings.Split(accept, ",") {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		mediaType, params, _ := strings.Cut(entry, ";")
		if !strings.EqualFold(strings.TrimSpace(mediaType), target) {
			continue
		}
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			kv := strings.TrimSpace(p)
			if !strings.HasPrefix(strings.ToLower(kv), "q=") {
				continue
			}
			val := strings.TrimSpace(kv[2:])
			parsed, err := parseQValue(val)
			if err != nil {
				continue
			}
			q = parsed
		}
		return q, true
	}
	return 0, false
}

// parseQValue accepts the digits-and-decimal subset RFC 7231 §5.3.1
// permits ("0", "0.5", "1", "1.000"). It exists rather than calling
// strconv directly so a malformed q-value does not silently ride
// through with an unrelated default.
func parseQValue(s string) (float64, error) {
	var (
		val      float64
		dec      float64 = 1
		afterDot bool
	)
	for _, ch := range s {
		switch {
		case ch == '.':
			if afterDot {
				return 0, errBadQValue
			}
			afterDot = true
		case ch >= '0' && ch <= '9':
			if afterDot {
				dec /= 10
				val += float64(ch-'0') * dec
			} else {
				val = val*10 + float64(ch-'0')
			}
		default:
			return 0, errBadQValue
		}
	}
	if val < 0 || val > 1 {
		return 0, errBadQValue
	}
	return val, nil
}

// mergeRedirectParams merges params into the query string of
// redirectURI, preserving any parameters the registered URI already
// carried (a static analytics suffix is a common registration). It is
// the single query-merge used by every redirect-mode authorization
// response, success and error alike, so the two cannot drift on
// encoding or on the treatment of a pre-existing query. A registered value
// that is no URI is escaped first, see [httpx.EscapeURI].
//
// Empty values are skipped: an absent state or iss must not surface as
// a stray "state=" on the wire.
func mergeRedirectParams(redirectURI string, params url.Values) (string, error) {
	if _, err := url.Parse(redirectURI); err != nil {
		return "", err
	}
	present := make(url.Values, len(params))
	for name := range params {
		if v := params.Get(name); v != "" {
			present.Set(name, v)
		}
	}
	return httpx.AddQuery(httpx.EscapeURI(redirectURI), present), nil
}

// stampCeremonyHeaders writes the hardening headers every dynamic
// ceremony response carries, whichever [interaction.Driver] ends up
// producing the body.
//
// The endpoint owns these rather than the Driver because they protect
// the ceremony itself, not the page's presentation: the interaction page
// holds the CSRF token and the continuation reference, and a consent
// page is one click away from a grant. A Driver the library did not
// write — a SPA renderer, an embedder's template engine — would
// otherwise have to re-derive the whole set to be as safe as the
// built-in one, and losing any of it is invisible until someone frames
// the page. Stamping before Render also lets a Driver that does know
// better override a value deliberately.
//
// Content-Security-Policy is deliberately not in the set. Only the
// Driver knows which origins its markup loads from, so a policy fixed
// here would either break a branded page or be too permissive to be
// worth sending; [interaction.Driver] documents it as the Driver's.
func stampCeremonyHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	// same-origin (not no-referrer): a no-referrer page makes the browser
	// serialize the Origin header of a same-origin form POST as "null"
	// (Fetch "Append a request Origin header" §3), which the interaction
	// CSRF Origin gate then rejects with 403.
	h.Set("Referrer-Policy", "same-origin")
}
