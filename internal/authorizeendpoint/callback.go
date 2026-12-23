package authorizeendpoint

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Bounds on the callback query. Anything outside them is malformed.
const (
	callbackMaxQueryBytes = 8192
	callbackMaxQueryKeys  = 32
)

// callbackRejectedDescription is the one description every pre-binding
// rejection answers with, so the response is no oracle for the reason.
const callbackRejectedDescription = "login session expired or invalid"

// serveCallback receives the browser back from an external redirect step
// at {CallbackPath}/{kind}. The order is fixed:
//
//  1. anything but GET (HEAD included) is 405 and changes nothing;
//  2. a malformed query is refused;
//  3. the interaction cookie must open: it is the browser binding;
//  4. the interaction must be live and not completed;
//  5. ClaimCallback checks pending, kind, expiry and state, and the claim
//     is persisted (CAS #1) before any embedder code runs;
//  6. only then does the tick call the Redirector, and its result is
//     persisted (CAS #2) whatever the outcome.
//
// Every rejection before step 6 is the same 400 whatever the reason,
// recorded with the reason on the audit stream, and leaves the pending
// callback in place so a third party cannot burn it. Query values never
// reach the response, the log or the audit record.
func serveCallback(w http.ResponseWriter, r *http.Request, deps resolved) {
	cw := &callbackResponseWriter{ResponseWriter: w}
	kind := r.PathValue("kind")
	if r.Method != http.MethodGet {
		httpx.MethodNotAllowed(cw, http.MethodGet)
		return
	}
	query, ok := parseCallbackQuery(r.URL.RawQuery)
	if !ok {
		rejectCallback(cw, r, deps, kind, "", authn.NewCallbackRejected(authn.CallbackRejectMalformed))
		return
	}
	uid, ok := openInteractionCookie(r, deps)
	if !ok {
		rejectCallback(cw, r, deps, kind, "", authn.NewCallbackRejected(authn.CallbackRejectMissingBinding))
		return
	}
	now := deps.now().UTC()
	arrival := authn.CallbackArrival{Kind: kind, State: query.Get("state"), Query: query}
	rec, state, claimed, ok := claimCallback(cw, r, deps, uid, arrival, now)
	if !ok {
		return
	}
	// The external login answered once; its answer is used up.
	deps.spent = true
	next, _, tickErr := deps.Authn.Tick(r.Context(), claimed, authn.Input{Callback: &arrival, Now: now})
	if _, _, err := persistAuthnState(r.Context(), deps, rec, state, next, rec.Step, now); err != nil {
		writeCallbackPersistFailure(cw, r, deps, rec.ClientID, err)
		return
	}
	if tickErr != nil {
		writeCallbackTickError(cw, r, deps, state, rec.ClientID, tickErr)
		return
	}
	// Leave the code-bearing callback URL out of history: resume where
	// /authorize sends the browser.
	http.Redirect(cw, r, deps.authorizeRedirectBase()+"/"+rec.ID, http.StatusSeeOther)
}

// claimCallback loads the interaction uid names, claims its pending
// callback for arrival and persists the claim. It returns the saved
// record and the claimed chain state; on ok=false it has written the
// response.
func claimCallback(
	w http.ResponseWriter,
	r *http.Request,
	deps resolved,
	uid string,
	arrival authn.CallbackArrival,
	now time.Time,
) (*store.Interaction, authorize.RequestState, authn.State, bool) {
	rec, err := findInteraction(r.Context(), deps, uid, now)
	if errors.Is(err, store.ErrNotFound) {
		rejectCallback(w, r, deps, arrival.Kind, "", authn.NewCallbackRejected(authn.CallbackRejectNoPending))
		return nil, authorize.RequestState{}, authn.State{}, false
	}
	if err != nil {
		writeCallbackServerError(w, r, deps.failing(auditevent.StageInteractionLookup, ""), "interaction store unavailable", err)
		return nil, authorize.RequestState{}, authn.State{}, false
	}
	state, err := authorize.UnmarshalState(rec.RawState)
	if err != nil {
		writeCallbackServerError(w, r, deps.failing(auditevent.StageInteractionDecode, rec.ClientID), "interaction state corrupted", err)
		return nil, authorize.RequestState{}, authn.State{}, false
	}
	clientID := rec.ClientID
	authnState, err := decodeAuthnState(state.Authn)
	if state.Completion != nil || err != nil {
		// A chain state this build cannot read is treated like an expired one.
		rejectCallback(w, r, deps, arrival.Kind, clientID, authn.NewCallbackRejected(authn.CallbackRejectNoPending))
		return nil, authorize.RequestState{}, authn.State{}, false
	}
	claimed, err := deps.Authn.ClaimCallback(authnState, arrival, now)
	if errors.Is(err, authn.ErrCallbackRejected) {
		rejectCallback(w, r, deps, arrival.Kind, clientID, err)
		return nil, authorize.RequestState{}, authn.State{}, false
	}
	if err != nil {
		writeCallbackServerError(w, r, deps.failing(auditevent.StageAuthenticationStep, clientID), "could not claim callback", err)
		return nil, authorize.RequestState{}, authn.State{}, false
	}
	savedRec, savedState, err := persistAuthnState(r.Context(), deps, rec, state, claimed, rec.Step, now)
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
		// Another request changed the record first; it holds the claim.
		rejectCallback(w, r, deps, arrival.Kind, clientID, authn.NewCallbackRejected(authn.CallbackRejectNoPending))
		return nil, authorize.RequestState{}, authn.State{}, false
	}
	if err != nil {
		writeCallbackServerError(w, r, deps.failing(auditevent.StageInteractionSave, clientID), "could not persist interaction", err)
		return nil, authorize.RequestState{}, authn.State{}, false
	}
	return savedRec, savedState, claimed, true
}

// parseCallbackQuery parses raw and reports whether it is a well-formed
// authorization response: within the size and key bounds, no repeated
// response parameter, a non-empty state, and at least one of code, error
// or response.
func parseCallbackQuery(raw string) (url.Values, bool) {
	if len(raw) > callbackMaxQueryBytes {
		return nil, false
	}
	query, err := url.ParseQuery(raw)
	if err != nil || len(query) > callbackMaxQueryKeys {
		return nil, false
	}
	// RFC 6749 §3.1: a response parameter MUST NOT repeat.
	single := []string{"state", "code", "iss", "error", "error_description", "error_uri", "response", "session_state"}
	if _, ok := httpx.FirstDuplicateParameter(query, single); !ok {
		return nil, false
	}
	if query.Get("state") == "" {
		return nil, false
	}
	if !query.Has("code") && !query.Has("error") && !query.Has("response") {
		return nil, false
	}
	return query, true
}

// rejectCallback records a pre-binding rejection and answers the fixed
// 400. The path kind is attacker-chosen text, so the audit record names
// it only when it is a configured kind.
func rejectCallback(w http.ResponseWriter, r *http.Request, deps resolved, kind, clientID string, err error) {
	extras := map[string]any{"reason": authn.CallbackRejectReason(err)}
	if slices.Contains(deps.CallbackKinds, kind) {
		extras["kind"] = kind
	}
	deps.auditEmitter().Emit(r.Context(), audit.Event{
		Name:     opAuditInteractionCallbackRejected,
		Level:    audit.LevelWarn,
		Message:  "interaction callback rejected",
		ClientID: clientID,
		Extras:   extras,
	})
	writeCallbackFailure(w, r, deps, http.StatusBadRequest, errInvalidRequest, callbackRejectedDescription)
}

// writeCallbackTickError answers a callback whose tick failed after the
// binding held. A declined login ends the authorization with
// access_denied at the client, as a risk denial does; any other failure
// is a fixed page on the callback response itself.
func writeCallbackTickError(w http.ResponseWriter, r *http.Request, deps resolved, state authorize.RequestState, clientID string, err error) {
	switch {
	case errors.Is(err, authn.ErrFactorDenied):
		emitAuthorizeError(w, r, deps, state.Library.ToRequest(), errAccessDenied, factorDeniedDescription)
	case errors.Is(err, authn.ErrFactorAbort), errors.Is(err, authn.ErrFactorRetry):
		writeCallbackFailure(w, r, deps, http.StatusBadRequest, errInvalidRequest, factorAbortDescription)
	default:
		writeCallbackServerError(w, r, deps.failing(auditevent.StageAuthenticationStep, clientID), "orchestrator failed", err)
	}
}

// writeCallbackPersistFailure answers a callback whose result could not
// be saved. A concurrent change is the same browser's other request, so
// it is told to reload; anything else is a server fault.
func writeCallbackPersistFailure(w http.ResponseWriter, r *http.Request, deps resolved, clientID string, err error) {
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
		writeCallbackFailure(w, r, deps, http.StatusConflict, errInvalidRequest, "interaction changed; reload before continuing")
		return
	}
	writeCallbackServerError(w, r, deps.failing(auditevent.StageInteractionSave, clientID), "could not persist interaction", err)
}

// writeCallbackServerError reports err and answers a fixed 500. deps carries
// the failure; see [resolved.failing].
func writeCallbackServerError(w http.ResponseWriter, r *http.Request, deps resolved, desc string, err error) {
	reportServerError(r, deps, desc, err)
	writeCallbackFailure(w, r, deps, http.StatusInternalServerError, errServerError, desc)
}

// writeCallbackFailure writes a fixed failure body: the Driver's error
// page when the request prefers HTML and the Driver renders one, the JSON
// envelope otherwise. The Driver renders into a buffer so a failed render
// leaves nothing behind, and cannot attach a cookie or a Location.
func writeCallbackFailure(w http.ResponseWriter, r *http.Request, deps resolved, status int, code, desc string) {
	if er, ok := deps.Driver.(interaction.ErrorRenderer); ok && wantsHTMLResponse(r) {
		buf := httpx.NewBufferedWriter(status)
		if err := er.RenderError(buf, r, interaction.ErrorPrompt{Code: code, Description: desc, Status: status}); err == nil {
			buf.Header().Del("Set-Cookie")
			buf.Header().Del("Location")
			_ = buf.Commit(w)
			return
		}
	}
	renderJSONError(w, status, code, desc)
}

// callbackResponseWriter applies the callback header set when the status
// line is written, after every other writer has had its say, so no path
// can leave a weaker Referrer-Policy or a cacheable response behind.
type callbackResponseWriter struct {
	http.ResponseWriter

	wroteHeader bool
}

func (c *callbackResponseWriter) WriteHeader(status int) {
	if !c.wroteHeader {
		c.wroteHeader = true
		stampCeremonyHeaders(c.ResponseWriter)
		// The callback URL carries the upstream code; keep it out of Referer.
		c.ResponseWriter.Header().Set("Referrer-Policy", "no-referrer")
		httpx.StampNoStore(c.ResponseWriter)
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *callbackResponseWriter) Write(b []byte) (int, error) {
	if !c.wroteHeader {
		c.WriteHeader(http.StatusOK)
	}
	return c.ResponseWriter.Write(b)
}

// Unwrap exposes the underlying writer to [http.ResponseController].
func (c *callbackResponseWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }
