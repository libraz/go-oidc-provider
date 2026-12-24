package authorizeendpoint

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/cookie"
	"github.com/libraz/go-oidc-provider/internal/displaytext"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/i18n"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// renderPrompt hands the prompt to the configured [interaction.Driver]
// and answers a render failure the Driver did not answer itself.
//
// A Driver that returns an error after committing its own status line
// (a template that failed midway through a body it had already started
// streaming) has already given the browser a response; appending a
// second one would splice an error page onto a half-rendered prompt, so
// the request ends there. A Driver that returns an error without ever
// touching the writer has committed nothing, and leaving it at that is
// what turned a template fault into an empty 200 OK: net/http writes an
// implicit 200 for a handler that returns having written nothing, so the
// browser is told the prompt rendered and shows a blank page. The
// distinction is what [committingResponseWriter] exists to record.
//
// The persisted interaction state is consistent either way — the prompt
// was saved before the render — so the user can reload into the same
// step once the deployment's template fault is fixed.
//
// The audit event rides on the branch the endpoint answers, not on every
// render error: a Driver that committed its own response already told
// the user what happened in whatever terms it chose, and the OP has
// nothing to add to a record of it. Only the branch where the Driver
// produced nothing leaves the fault to the OP. A render that ended because
// the browser had left raises none.
func renderPrompt(w http.ResponseWriter, r *http.Request, deps resolved, clientID string, prompt interaction.Prompt) {
	rw := &committingResponseWriter{ResponseWriter: w}
	err := deps.Driver.Render(rw, r, prompt)
	if err == nil || rw.committed {
		return
	}
	if !endpointsupport.CallerLeft(r.Context(), err) {
		extras := auditevent.FailureExtras(auditevent.StagePageRender, true)
		extras["prompt_type"] = prompt.Type
		deps.auditEmitter().Emit(r.Context(), audit.Event{
			Name:     opAuditInteractionRenderFailed,
			Level:    audit.LevelError,
			Message:  "interaction driver could not render the prompt",
			ClientID: clientID,
			Extras:   extras,
			Cause:    err,
		})
	}
	const description = "could not render interaction prompt"
	renderServerError(w, r, deps.failing(auditevent.StagePageRender, clientID), description, audit.Logged(err, audit.LevelError))
}

// committingResponseWriter records whether the wrapped writer was
// committed: any WriteHeader, Write or Flush sends the response head, so
// each marks the response as belonging to the code that made the call.
// It wraps the writer only for the duration of a
// [interaction.Driver.Render] call.
type committingResponseWriter struct {
	http.ResponseWriter

	committed bool
}

func (w *committingResponseWriter) WriteHeader(status int) {
	w.committed = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *committingResponseWriter) Write(p []byte) (int, error) {
	w.committed = true
	return w.ResponseWriter.Write(p)
}

// Flush keeps a streaming Driver working through the wrapper. The
// delegation goes through [http.ResponseController] so it reaches the
// real writer whether or not that writer implements [http.Flusher]
// directly.
func (w *committingResponseWriter) Flush() {
	w.committed = true
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap exposes the wrapped writer to [http.ResponseController] so a
// Driver reaching for a capability this wrapper does not name (deadline
// control, connection hijacking) still finds it.
func (w *committingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// stampChooserAddAccountURL fills the chooser prompt's "add another
// account" target from the persisted authorize request. The URL carries
// OP-private markers; /authorize honours them only when the browser still
// presents a session cookie for the same chooser group.
//
// The target is a bare query-parameter /authorize URL. When the deployment
// mandates PAR (RequirePAR, e.g. FAPI 2.0) /authorize rejects any request that
// lacks a request_uri before the markers are read, so such a URL is
// unfollowable. Rather than hand the chooser UI a link the OP itself will
// reject, the AddAccountURL is left empty under RequirePAR; a driver renders
// the "add account" affordance only when the field is non-empty. PAR-minted
// add-account re-entry is a separate feature, not wired in this path.
func stampChooserAddAccountURL(deps resolved, prompt *interaction.Prompt, st authn.State, reqState authorize.RequestState) error {
	if prompt == nil || prompt.Type != authn.ChooserPromptType || st.ChooserGroupID == "" {
		return nil
	}
	if deps.RequirePAR {
		return nil
	}
	data, ok := prompt.Data.(interaction.ChooserPromptData)
	if !ok {
		return nil
	}
	values, err := chooserAddAccountValues(reqState.Library, st.ChooserGroupID)
	if err != nil {
		return err
	}
	data.AddAccountURL = deps.AuthorizePath + "?" + values.Encode()
	prompt.Data = data
	return nil
}

func chooserAddAccountValues(s authorize.RequestSnapshot, chooserGroupID string) (url.Values, error) {
	values, err := s.Values()
	if err != nil {
		return nil, err
	}
	values.Set("prompt", interaction.PromptLogin)
	values.Set("_oidc_add_account", "1")
	values.Set("_oidc_chooser_group", chooserGroupID)
	return values, nil
}

// stampAccountHints tells the password prompt which account to expect. The
// request's login_hint is unverified RP input that only pre-fills the
// username. A request naming one End-User locks the sign-in to it instead,
// and a front end shows the username read-only, so there login_hint is
// passed on only when it is that account's username.
func stampAccountHints(
	ctx context.Context,
	deps resolved,
	prompt *interaction.Prompt,
	reqState authorize.RequestState,
) {
	data, ok := prompt.Data.(interaction.PasswordPromptData)
	if !ok {
		return
	}
	req := reqState.Library.ToRequest()
	if sub := req.NamedSubject(); sub != "" {
		data.IDTokenHintSub, data.IDTokenHintLocked = sub, true
		data.UsernameHint = lockedUsername(ctx, deps, req)
	} else if data.UsernameHint == "" {
		data.UsernameHint = req.LoginHint
	}
	prompt.Data = data
}

// stampConsentDetails puts the request's authorization_details and the claims
// it names on the consent prompt: approving it records each of them on the
// grant, so the user has to see them (RFC 9396 §3.1).
func stampConsentDetails(deps resolved, prompt *interaction.Prompt, reqState authorize.RequestState) {
	data, ok := prompt.Data.(interaction.ConsentScopePromptData)
	if !ok {
		return
	}
	req := reqState.Library.ToRequest()
	data.AuthorizationDetails = req.AuthorizationDetails
	data.Claims = deps.claimsRule().Named(req.Claims, req.Scope)
	prompt.Data = data
}

// lockedUsername returns the request's login_hint when it is the username
// of the account a verified id_token_hint names, and "" otherwise. A bare
// claims.id_token.sub is not enough: anybody can write one, and the answer
// would confirm which username belongs to it. A username with a direction
// control is not returned either: a page cannot both show it safely and
// submit it.
func lockedUsername(ctx context.Context, deps resolved, req *authorize.Request) string {
	if req.LoginHint == "" || req.IDTokenHintSubject == "" || deps.UserByUsername == nil ||
		displaytext.Plain(req.LoginHint) != req.LoginHint {
		return ""
	}
	user, err := deps.UserByUsername(ctx, req.LoginHint)
	if err != nil || user == nil {
		logUnlockedUsername(ctx, deps, req, auditevent.StageUserLookup, err)
		return ""
	}
	projected, err := projectRequestedSubject(ctx, deps, req, nil, user.Subject)
	if err != nil {
		logUnlockedUsername(ctx, deps, req, auditevent.StageSubjectProject, err)
		return ""
	}
	if !req.AdmitsSubject(projected.Sub) {
		return ""
	}
	return req.LoginHint
}

// logUnlockedUsername logs a fault that keeps the username off the prompt. An
// unknown username or a client removed meanwhile is an answer, not a fault.
func logUnlockedUsername(ctx context.Context, deps resolved, req *authorize.Request, stage auditevent.FailureStage, err error) {
	if err == nil || errors.Is(err, store.ErrNotFound) {
		return
	}
	endpointsupport.LogFault(ctx, deps.auditEmitter(), "a sign-in page goes on without the hinted username",
		endpointsupport.ServerFault{Endpoint: deps.endpoint, Stage: stage, ClientID: req.ClientID, Err: err})
}

// stampPromptLocale walks the locale priority chain through the
// configured [i18n.Resolver] and stamps the result onto prompt.
// A nil resolver leaves the locale fields empty so direct callers
// (unit tests, embedders that do not need i18n) keep the legacy
// shape. The cookie is read from the request unparsed; the resolver
// performs the BCP 47 normalisation.
func stampPromptLocale(r *http.Request, deps resolved, prompt *interaction.Prompt, st authn.State, reqState authorize.RequestState) {
	if deps.LocaleResolver == nil || prompt == nil {
		return
	}
	cookieVal := ""
	if c, err := r.Cookie(cookie.LocaleProfile.Name); err == nil {
		cookieVal = c.Value
	}
	tag := deps.LocaleResolver.Resolve(r.Context(), i18n.Request{
		Subject:        st.Subject,
		UILocales:      reqState.Library.UILocales,
		Cookie:         cookieVal,
		AcceptLanguage: r.Header.Get("Accept-Language"),
	})
	prompt.Locale = string(tag)
	if len(reqState.Library.UILocales) > 0 {
		prompt.UILocalesHint = slices.Clone(reqState.Library.UILocales)
	}
	available := deps.LocaleResolver.Available()
	if len(available) > 0 {
		out := make([]string, len(available))
		for i, t := range available {
			out[i] = string(t)
		}
		prompt.LocalesAvailable = out
	}
	stampPromptText(deps.LocaleResolver, tag, prompt)
}

// stampPromptText resolves the input labels, the factor-choice option
// labels and the prompt error message in tag. It copies every slice and
// struct it writes to, because the prompt is a shallow copy of a value the
// authenticator may reuse. A key the catalogue lacks leaves its text empty.
func stampPromptText(res *i18n.Resolver, tag i18n.Tag, prompt *interaction.Prompt) {
	resolve := func(key string) string {
		if text, ok := res.Message(tag, key, nil); ok {
			return text
		}
		return ""
	}
	if len(prompt.Inputs) > 0 {
		inputs := slices.Clone(prompt.Inputs)
		for i := range inputs {
			inputs[i].LabelText = resolve(inputs[i].Label)
		}
		prompt.Inputs = inputs
	}
	if data, ok := prompt.Data.(interaction.FactorChoicePromptData); ok && len(data.Options) > 0 {
		options := slices.Clone(data.Options)
		for i := range options {
			options[i].LabelText = resolve(options[i].Label)
		}
		data.Options = options
		prompt.Data = data
	}
	if prompt.Error != nil {
		perr := *prompt.Error
		perr.Message = resolve(interaction.PromptErrorMessageKey(perr.Code))
		prompt.Error = &perr
	}
}
