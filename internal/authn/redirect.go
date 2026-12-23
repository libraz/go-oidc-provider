package authn

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// This file is the redirect step: a factor whose Begin sends the browser
// to an upstream and whose completion arrives at the OP callback. The
// round trip runs in three ticks the HTTP layer persists in between:
// Begin ([Orchestrator.beginRedirect]) mints the state and PKCE verifier
// and returns [State.Outbound]; [Orchestrator.ClaimCallback] binds the
// returning browser to the pending without calling the embedder; the
// Callback tick ([Orchestrator.consumeCallback]) then runs
// [Redirector.Callback] once and records the result without beginning
// the next step. State, verifier and callback query never reach a log
// or an audit event.

const (
	// redirectSecretBytes is the entropy of the minted state and PKCE
	// verifier; base64url-encoded it is the 43 characters RFC 7636 allows.
	redirectSecretBytes = 32

	// maxRedirectURLLen bounds the outbound authorization URL.
	maxRedirectURLLen = 8192

	// maxRedirectScratch bounds [RedirectTarget.Scratch].
	maxRedirectScratch = 16 * 1024

	// authTimeSkew is the clock skew allowed on a factor Result's
	// AuthTime, in both directions.
	authTimeSkew = 60 * time.Second
)

// Reasons a callback is rejected, as reported by [CallbackRejectReason].
const (
	CallbackRejectMalformed      = "malformed"
	CallbackRejectMissingBinding = "missing_binding"
	CallbackRejectNoPending      = "no_pending"
	CallbackRejectKindMismatch   = "kind_mismatch"
	CallbackRejectStateMismatch  = "state_mismatch"
	CallbackRejectExpired        = "expired"
)

// ErrCallbackRejected is returned when a callback arrival does not match
// the pending redirect. The State is left unchanged, so a rejected
// callback never spends the pending. [CallbackRejectReason] reads which
// check failed.
var ErrCallbackRejected = errors.New("authn: callback rejected")

var (
	// errRedirectURLInvalid reports an authorization URL that failed the
	// outbound checks. It is a server fault: the embedder built it.
	errRedirectURLInvalid = errors.New("authn: redirect step returned an invalid authorization URL")

	// errRedirectScratchTooLarge reports a [RedirectTarget.Scratch] over
	// maxRedirectScratch.
	errRedirectScratchTooLarge = errors.New("authn: redirect step scratch exceeds its size bound")

	// errRedirectRetryEnded replaces an [ErrFactorRetry] from Callback:
	// there is no prompt to present again, so the step ends.
	errRedirectRetryEnded = fmt.Errorf("authn: redirect step rejected the upstream response: %w", ErrFactorAbort)

	// errAuthTimeOutOfRange reports a factor Result whose AuthTime is in
	// the future or older than a required re-authentication, or a Callback
	// Result that carries none.
	errAuthTimeOutOfRange = fmt.Errorf("authn: factor result auth_time is out of range: %w", ErrFactorAbort)

	// errRedirectAbandoned ends an attempt whose claimed callback never
	// recorded a result.
	errRedirectAbandoned = fmt.Errorf("authn: redirect callback was claimed but did not complete: %w", ErrFactorAbort)

	// errRedirectNoPrompt is what the [redirectFactor] view returns if
	// it is ever driven as a prompt-shaped factor.
	errRedirectNoPrompt = errors.New("authn: a redirect step has no prompt to begin or continue")
)

// callbackRejectedError carries the reason behind [ErrCallbackRejected].
type callbackRejectedError struct {
	reason string
}

func (e *callbackRejectedError) Error() string { return "authn: callback rejected: " + e.reason }

func (e *callbackRejectedError) Unwrap() error { return ErrCallbackRejected }

// NewCallbackRejected returns an error matching [ErrCallbackRejected]
// that reports reason, which MUST be one of the CallbackReject*
// constants. The HTTP layer uses it for the checks it runs before
// [Orchestrator.ClaimCallback].
func NewCallbackRejected(reason string) error {
	return &callbackRejectedError{reason: reason}
}

// CallbackRejectReason returns the reason carried by an
// [ErrCallbackRejected] error, or "" for any other error.
func CallbackRejectReason(err error) string {
	var rejected *callbackRejectedError
	if errors.As(err, &rejected) {
		return rejected.reason
	}
	return ""
}

// RedirectSpec is the compiled form of a redirect step.
type RedirectSpec struct {
	// Redirector is the upstream protocol implementation.
	Redirector Redirector

	// CallbackURL is the absolute OP callback URL of this step's kind.
	CallbackURL string

	// AllowedHosts lists the host[:port] values, matched exactly, the
	// authorization URL may name.
	AllowedHosts []string
}

// compileRedirect checks the redirect step s and returns a copy of its
// spec the compiled flow owns. where names s in error messages.
func compileRedirect(where string, s LoginFlowStep) (*RedirectSpec, error) {
	switch {
	case s.Authenticator != nil:
		return nil, fmt.Errorf("authn: %s sets both Redirect and Authenticator", where)
	case s.IsCaptcha:
		return nil, fmt.Errorf("authn: %s redirect step must not be a captcha step", where)
	case s.Redirect.Redirector == nil:
		return nil, fmt.Errorf("authn: %s.Redirect.Redirector is nil", where)
	}
	if callbackHostname(s.Redirect.CallbackURL) == "" {
		return nil, fmt.Errorf("authn: %s.Redirect.CallbackURL is not an absolute URL", where)
	}
	spec := *s.Redirect
	spec.AllowedHosts = slices.Clone(spec.AllowedHosts)
	return &spec, nil
}

// callbackHostname is the host name of the OP callback URL, or "" when
// it does not parse as an absolute URL.
func callbackHostname(callbackURL string) string {
	u, err := url.Parse(callbackURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// redirectFactor presents a [Redirector] as the [Authenticator] the
// factor bookkeeping reads (type, level, amr, enrollment). Begin and
// Continue are never dispatched: the orchestrator drives a redirect step
// through beginRedirect and consumeCallback.
type redirectFactor struct {
	r Redirector
}

// newRedirectFactor returns the [redirectFactor] view of r, keeping the
// [EnrollmentProber] of r visible.
func newRedirectFactor(r Redirector) Authenticator { //nolint:ireturn,nolintlint // the view's shape depends on whether r probes enrollment.
	base := redirectFactor{r: r}
	if prober, ok := r.(EnrollmentProber); ok {
		return struct {
			redirectFactor
			EnrollmentProber
		}{base, prober}
	}
	return base
}

// Type implements [Authenticator].
func (f redirectFactor) Type() FactorType { return f.r.Type() }

// AAL implements [Authenticator].
func (f redirectFactor) AAL() AAL { return f.r.AAL() }

// AMR implements [Authenticator].
func (f redirectFactor) AMR() string { return f.r.AMR() }

// Prompts implements [Authenticator]; a redirect step renders none.
func (redirectFactor) Prompts() []string { return nil }

// Begin implements [Authenticator].
func (redirectFactor) Begin(context.Context, BeginInput) (interaction.Step, error) {
	return interaction.Step{}, errRedirectNoPrompt
}

// Continue implements [Authenticator].
func (redirectFactor) Continue(context.Context, ContinueInput) (interaction.Step, error) {
	return interaction.Step{}, errRedirectNoPrompt
}

// WithRedirectLockoutCounter returns r gated by the cross-factor
// brute-force counter c, as [WithLockoutCounter] gates an authenticator:
// a locked subject is refused with [ErrFactorLocked] before AuthorizeURL
// and Callback run, a Callback that reports [ErrFactorRetry] counts one
// failure, and a Callback that completes resets the count, or is refused with
// [ErrFactorLocked] when a lock engaged during the round trip. The
// optional [EnrollmentProber] of r stays visible. A nil c returns r
// unchanged.
func WithRedirectLockoutCounter(r Redirector, c *lockout.Counter) Redirector { //nolint:ireturn,nolintlint // the wrapper's shape depends on whether r probes enrollment.
	if c == nil {
		return r
	}
	base := &lockoutRedirector{Redirector: r, counter: c}
	if prober, ok := r.(EnrollmentProber); ok {
		return struct {
			*lockoutRedirector
			EnrollmentProber
		}{base, prober}
	}
	return base
}

// lockoutRedirector is the [WithRedirectLockoutCounter] wrapper. Type,
// AAL and AMR pass through to the wrapped Redirector.
type lockoutRedirector struct {
	Redirector
	counter *lockout.Counter
}

// AuthorizeURL implements [Redirector].
func (r *lockoutRedirector) AuthorizeURL(ctx context.Context, in RedirectInput) (RedirectTarget, error) {
	if err := r.counter.Guard(ctx, in.Subject, stepLockoutErrs); err != nil {
		return RedirectTarget{}, err
	}
	return r.Redirector.AuthorizeURL(ctx, in)
}

// Callback implements [Redirector].
func (r *lockoutRedirector) Callback(ctx context.Context, in CallbackInput) (interaction.Result, error) {
	attempt, err := r.counter.Admit(ctx, in.Subject, stepLockoutErrs)
	if err != nil {
		return interaction.Result{}, err
	}
	defer attempt.Cancel(ctx)
	res, err := r.Redirector.Callback(ctx, in)
	if lerr := settleLockout(ctx, attempt, err == nil, err); lerr != nil {
		return interaction.Result{}, lerr
	}
	return res, err
}

// beginRedirect begins the redirect step: it mints the state and PKCE
// verifier, asks the Redirector for the authorization URL, validates it,
// and records the pending round trip. It returns an empty Step with
// [State.Outbound] set. Beginning again while a pending is outstanding
// replaces it, so the earlier state no longer matches.
func (o *Orchestrator) beginRedirect(ctx context.Context, st State, step compiledStep, now time.Time) (State, interaction.Step, error) {
	spec := step.redirect
	state, err := keys.RandomBase64URL(redirectSecretBytes)
	if err != nil {
		o.reportBeginFailure(ctx, st, step.kind, err)
		return st, interaction.Step{}, fmt.Errorf("authn: redirect state: %w", err)
	}
	verifier, err := keys.RandomBase64URL(redirectSecretBytes)
	if err != nil {
		o.reportBeginFailure(ctx, st, step.kind, err)
		return st, interaction.Step{}, fmt.Errorf("authn: redirect code verifier: %w", err)
	}
	challenge := pkceS256(verifier)
	target, err := spec.Redirector.AuthorizeURL(ctx, RedirectInput{
		Subject:         o.stepSubject(st, step.kind),
		ClientID:        st.ClientID,
		AuthTime:        now,
		RequestedScopes: st.RequestedScopes,
		Client:          st.Client,
		RemoteIP:        st.RemoteIP,
		State:           state,
		CodeChallenge:   challenge,
		CallbackURL:     spec.CallbackURL,
		ReauthRequired:  st.FreshAuthDemanded,
	})
	if err != nil {
		o.reportBeginFailure(ctx, st, step.kind, err)
		return st, interaction.Step{}, err
	}
	if !validOutboundURL(target.URL, state, challenge, spec) {
		o.emitStepBeginFailed(ctx, st, step.kind, beginFailedRedirectURLInvalid)
		return st, interaction.Step{}, errRedirectURLInvalid
	}
	if len(target.Scratch) > maxRedirectScratch {
		o.reportBeginFailure(ctx, st, step.kind, errRedirectScratchTooLarge)
		return st, interaction.Step{}, errRedirectScratchTooLarge
	}
	stateHash := sha256.Sum256([]byte(state))
	// Advancing the counter retires any StateRef still outstanding.
	st.StepCounter++
	st.ActiveStepKind = step.kind
	st.ActiveInputs = nil
	st.FactorScratch = slices.Clone(target.Scratch)
	st.RedirectPending = &RedirectPending{
		Kind:         step.kind,
		StateHash:    stateHash[:],
		CodeVerifier: verifier,
		IssuedAt:     now,
		ExpiresAt:    now.Add(stateRefTTL),
	}
	st.Outbound = target.URL
	return st, interaction.Step{}, nil
}

// validOutboundURL reports whether raw is an authorization URL the
// browser may be sent to: absolute https, no userinfo or fragment, only
// printable ASCII, a host in spec.AllowedHosts that is not the OP's own,
// and exactly one state, code_challenge and code_challenge_method=S256,
// each equal to the minted value.
func validOutboundURL(raw, state, challenge string, spec *RedirectSpec) bool {
	if raw == "" || len(raw) > maxRedirectURLLen || strings.ContainsRune(raw, '#') || !printableURLBytes(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() == "" {
		return false
	}
	if !authorityAsWritten(raw, u.Host) {
		return false
	}
	if !slices.ContainsFunc(spec.AllowedHosts, func(h string) bool { return strings.EqualFold(h, u.Host) }) {
		return false
	}
	// An upstream on the OP's host would overwrite the OP's __Host- cookies.
	if strings.EqualFold(u.Hostname(), callbackHostname(spec.CallbackURL)) {
		return false
	}
	return carriesMintedParams(u.RawQuery, state, challenge)
}

// printableURLBytes reports whether raw is printable ASCII with no space
// and no backslash, which browsers treat as a path separator.
func printableURLBytes(raw string) bool {
	for i := range len(raw) {
		if b := raw[i]; b <= 0x20 || b >= 0x7f || b == '\\' {
			return false
		}
	}
	return true
}

// carriesMintedParams reports whether rawQuery carries exactly one state,
// code_challenge and code_challenge_method=S256, each the minted value.
func carriesMintedParams(rawQuery, state, challenge string) bool {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false
	}
	return onlyValue(q, "state", state) &&
		onlyValue(q, "code_challenge", challenge) &&
		onlyValue(q, "code_challenge_method", "S256")
}

// authorityAsWritten reports whether raw spells its authority as host
// verbatim, with no escapes the parser would have decoded, followed by
// the end of the URL, a path or a query.
func authorityAsWritten(raw, host string) bool {
	authority := "https://" + host
	if len(raw) < len(authority) || !strings.EqualFold(raw[:len(authority)], authority) {
		return false
	}
	rest := raw[len(authority):]
	return rest == "" || rest[0] == '/' || rest[0] == '?'
}

// onlyValue reports whether q carries name exactly once, equal to want.
func onlyValue(q url.Values, name, want string) bool {
	v := q[name]
	return len(v) == 1 && v[0] == want
}

// pkceS256 is the RFC 7636 S256 code challenge of verifier.
func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// stateHashMatches compares SHA-256 of state with want in constant time.
func stateHashMatches(want []byte, state string) bool {
	sum := sha256.Sum256([]byte(state))
	return subtle.ConstantTimeCompare(sum[:], want) == 1
}

// ClaimCallback binds a callback arrival to the pending redirect of st.
// It calls no embedder code. A mismatch returns an [ErrCallbackRejected]
// error and st unchanged; the checks run in the order no_pending,
// kind_mismatch, expired, state_mismatch. On a match the pending is
// marked claimed and the step counter advances; the HTTP layer persists
// that State before it ticks with [Input.Callback], so at most one
// arrival per state reaches [Redirector.Callback].
func (*Orchestrator) ClaimCallback(st State, a CallbackArrival, now time.Time) (State, error) {
	p := st.RedirectPending
	switch {
	case p == nil || p.Claimed:
		return st, NewCallbackRejected(CallbackRejectNoPending)
	case p.Kind != a.Kind || st.ActiveStepKind != a.Kind:
		return st, NewCallbackRejected(CallbackRejectKindMismatch)
	case !now.Before(p.ExpiresAt):
		return st, NewCallbackRejected(CallbackRejectExpired)
	case !stateHashMatches(p.StateHash, a.State):
		return st, NewCallbackRejected(CallbackRejectStateMismatch)
	}
	claimed := *p
	claimed.Claimed = true
	st.RedirectPending = &claimed
	st.StepCounter++
	return st, nil
}

// settlePendingRedirect resolves the pending redirect of a tick that
// carries neither a submission nor a callback. An unclaimed pending is
// dropped so the step begins again with a fresh state; a claimed one
// means its callback never recorded a result (a concurrent loser or a
// crash), so the attempt ends.
func settlePendingRedirect(st State) (State, error) {
	claimed := st.RedirectPending.Claimed
	st.RedirectPending = nil
	st.FactorScratch = nil
	if claimed {
		return st, errRedirectAbandoned
	}
	return st, nil
}

// consumeCallback completes the redirect step a claimed callback names.
// It runs [Redirector.Callback], spends the pending and scratch whatever
// the outcome, checks and records the Result, and returns an empty Step
// without beginning the next step: the HTTP layer sends the browser on
// to the interaction, whose next tick advances the chain.
func (o *Orchestrator) consumeCallback(ctx context.Context, st State, in Input) (State, interaction.Step, error) {
	a := in.Callback
	p := st.RedirectPending
	if p == nil || !p.Claimed || p.Kind != a.Kind || st.ActiveStepKind != a.Kind || !stateHashMatches(p.StateHash, a.State) {
		return st, interaction.Step{}, ErrInvalidStep
	}
	step, ok := o.cfg.LoginFlow.byKind[a.Kind]
	if !ok || step.redirect == nil {
		return st, interaction.Step{}, ErrInvalidStep
	}
	issuedAt := p.IssuedAt
	cin := CallbackInput{
		Subject:         o.stepSubject(st, step.kind),
		ClientID:        st.ClientID,
		AuthTime:        st.AuthTime,
		RequestedScopes: st.RequestedScopes,
		Client:          st.Client,
		RemoteIP:        st.RemoteIP,
		Query:           a.Query,
		CodeVerifier:    p.CodeVerifier,
		Scratch:         st.FactorScratch,
	}
	st.RedirectPending = nil
	st.FactorScratch = nil
	res, err := step.redirect.Redirector.Callback(ctx, cin)
	if err != nil {
		return o.failRedirectCallback(ctx, st, step, in.Now, err)
	}
	if rerr := checkRedirectAuthTime(res.AuthTime, issuedAt, in.Now, st.FreshAuthDemanded); rerr != nil {
		return retireActiveFactorToken(st), interaction.Step{}, rerr
	}
	if rerr := o.guardStepResult(st, step, res, in.Now); rerr != nil {
		return retireActiveFactorToken(st), interaction.Step{}, rerr
	}
	return o.recordLoginFlowResult(ctx, st, step, res, in.Now), interaction.Step{}, nil
}

// failRedirectCallback files a Callback error and ends the step. A retry
// is counted like any rejected credential but ends the step as an abort,
// since there is no prompt to present again; [ErrFactorDenied] and every
// other error pass through for the HTTP layer to classify.
func (o *Orchestrator) failRedirectCallback(ctx context.Context, st State, step compiledStep, now time.Time, err error) (State, interaction.Step, error) {
	verdict := classifyFactorError(err)
	err = o.recordFactorFailure(ctx, st, now, step.factor, verdict, err)
	st = retireActiveFactorToken(st)
	if verdict == credentialRejected {
		return countRejection(st), interaction.Step{}, errRedirectRetryEnded
	}
	return st, interaction.Step{}, err
}

// checkRedirectAuthTime is [checkAuthTime] measured from the outbound issue
// time, and refuses a Callback Result that reports no time at all.
func checkRedirectAuthTime(authTime, issuedAt, now time.Time, fresh bool) error {
	if authTime.IsZero() {
		return errAuthTimeOutOfRange
	}
	return checkAuthTime(authTime, issuedAt, now, fresh)
}
