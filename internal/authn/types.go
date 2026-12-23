package authn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"time"

	opauthn "github.com/libraz/go-oidc-provider/op/authn"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// This file is the orchestrator's pure data surface: the [Phase]
// enum, the [State] persistence carrier, the per-tick [Input], the
// public construction [Config], and the sentinel error set. Splitting
// these out of orchestrator.go keeps the state machine entry points
// (Tick / consumeSubmission) front and centre when reading the file.

// Phase enumerates the orchestrator's high-level chain stages. The
// values are stored only in [State] (not persisted) so they can move
// freely between releases; they exist to keep the [Orchestrator.Tick]
// dispatch table readable.
type Phase int

// Phase values. The chain runs strictly forward through these values:
// [Tick] never moves a [State] backwards.
const (
	// PhaseBeforeAuthn is the stage before any factor's
	// [Authenticator.Begin] runs. The orchestrator inserts every
	// pending [TriggerBeforeAuthn] / [TriggerAlways]
	// interaction here.
	PhaseBeforeAuthn Phase = iota

	// PhaseAuthn is the stage during which the orchestrator drives
	// the login flow's steps. The active step's kind is held in
	// [State.ActiveStepKind].
	PhaseAuthn

	// PhaseAfterAuthn is the stage between the last factor and the
	// token-gate stage. The orchestrator inserts every pending
	// [TriggerAfterAuthn] interaction here, the built-in consent
	// interaction first.
	PhaseAfterAuthn

	// PhaseBeforeToken is the stage between consent and the chain
	// terminating. The orchestrator inserts every pending
	// [TriggerBeforeToken] interaction here, so none of them can be
	// skipped by a chain that reaches the terminal Result.
	PhaseBeforeToken

	// PhaseDone is the terminal stage. [Tick] returns
	// [ErrChainComplete] when called with a [State] in this phase.
	PhaseDone
)

// State is the orchestrator's per-attempt state carrier. The struct is
// pure data: every field is the orchestrator's own representation of
// the in-flight chain. The HTTP layer persists [State] across requests
// using whatever encoding it picks; the orchestrator does no I/O of
// its own.
// Callers that need to copy a State (e.g., to journal it) MUST treat
// [State.Factors] and [State.InteractionsRun] as the values to deep-
// copy; mutating them after a [Tick] returns is undefined.
type State struct {
	// InteractionUID is the orchestrator-issued identifier for this
	// authorization attempt. The signer binds StateRef tokens to it
	// so a token cannot replay across two interactions.
	InteractionUID string

	// Subject is the OP-internal subject identifier the most recent
	// authenticator bound, or "" when no factor has identified the
	// user yet.
	Subject string

	// ClientID is the OAuth client_id of the relying party that
	// started the authorization request.
	ClientID string

	// Client is the read-only projection of the requesting client.
	// The HTTP layer populates it once when initialising the chain;
	// the orchestrator forwards it through every
	// [BeginInput.Client]. Empty for chains created before this
	// field was added (no schema migration required because Go's
	// json.Unmarshal tolerates missing fields).
	Client interaction.ClientView `json:"client,omitempty"`

	// RemoteIP is the client IP after trusted-proxy normalisation.
	// The orchestrator never invents a value here; it must have been
	// written by the HTTP layer before the first [Tick].
	RemoteIP netip.Addr

	// UserAgent is the request's User-Agent header truncated to a
	// sane bound by the HTTP layer.
	UserAgent string

	// AuthTime is the wall-clock time the interaction was created, and
	// then the time the last factor that reported one confirmed the user.
	// The orchestrator passes it to every [BeginInput.AuthTime]
	// so [time.Now()] never has to be called from authenticator code.
	AuthTime time.Time

	// StartedAt keeps the creation time once a factor has replaced
	// AuthTime. Zero until then.
	StartedAt time.Time `json:"started_at,omitzero"`

	// Factors is the per-step record of every successful
	// [Authenticator.Continue]. The slice is consumed by
	// [Aggregate] when the chain reaches [PhaseDone].
	Factors []Factor

	// CaptchaFailures counts the tokens the [CaptchaVerifier]
	// rejected during this attempt. It is deliberately separate from
	// [State.LastFailures]: captcha is out-of-band from the
	// brute-force feed, so a rejected token must not push the chain
	// further into the gate it is trying to clear. The orchestrator
	// aborts the chain once the count reaches its internal ceiling so
	// a verifier that rejects everything (misconfigured site key,
	// upstream outage) cannot trap the user in an endless challenge
	// loop. A cleared challenge resets it to zero.
	CaptchaFailures int `json:"captcha_failures,omitempty"`

	// ActiveFactorIdx is no longer read or written by the
	// orchestrator; [State.ActiveStepKind] identifies the active step.
	ActiveFactorIdx int

	// ActiveInteractionName is the [Interaction.Name] of the
	// active interaction, or "" when none is mid-ceremony. The
	// orchestrator uses it to route [interaction.FormSubmission] back to the
	// originating Interaction.
	ActiveInteractionName string

	// ActiveInputs is the [interaction.Prompt.Inputs] list of the
	// prompt the orchestrator most recently emitted. The next
	// submission is validated against this copy — never against a
	// list the client sends — so a caller cannot declare away the
	// constraints its own prompt advertised. It is replaced on every
	// emitted prompt and stays empty for an informational prompt that
	// declares no inputs.
	ActiveInputs []interaction.FieldSpec `json:"active_inputs,omitempty"`

	// StepCounter is a monotonic counter the orchestrator embeds
	// into every issued StateRef. Incrementing on every emitted
	// [interaction.Prompt] prevents a stale token from being replayed after
	// the chain advances.
	StepCounter int

	// Phase tracks the orchestrator's current chain stage. See
	// [Phase].
	Phase Phase

	// InteractionsRun records which [Interaction.Name] values
	// have already completed during this attempt. The orchestrator
	// does not insert the same Interaction twice.
	InteractionsRun map[string]bool

	// LastFailures is the count of rejected submissions during this
	// attempt; it only grows. Factor rules and the Decider read it as
	// [LoginFlowContext.FailedAttempts]. It is not a brute-force bound:
	// overlapping submissions save the state once, so they count once
	// here. The bound is [lockout.Counter].
	LastFailures int

	// FailuresSinceCaptcha counts the same rejections as LastFailures but
	// restarts at zero when a captcha step is solved. Rules whose step is
	// a captcha read it as [LoginFlowContext.FailedAttempts].
	FailuresSinceCaptcha int `json:"failures_since_captcha,omitempty"`

	// FactorScratch is the opaque byte slice the active factor's
	// most recent [interaction.Step.Scratch] return populated. The
	// orchestrator persists it across the Begin → Continue boundary
	// and feeds it back to [Authenticator.Continue] through
	// [ContinueInput.Scratch]. It is cleared automatically when the
	// active factor terminates (Result or hard error).
	FactorScratch []byte `json:"factor_scratch,omitempty"`

	// SuspendedStepKind and SuspendedScratch hold the factor ceremony a
	// captcha interposed on, so that its step can resume once the captcha
	// is solved. Empty when nothing is suspended.
	SuspendedStepKind string `json:"suspended_step_kind,omitempty"`
	SuspendedScratch  []byte `json:"suspended_scratch,omitempty"`

	// RequestedScopes is the scope list the relying party asked for
	// in the authorize request. The HTTP layer populates it when
	// initialising the chain; the orchestrator forwards it through
	// every [BeginInput.RequestedScopes] / [ContinueInput.RequestedScopes]
	// so the consent interaction (and any user extension that needs
	// the same surface) can read it without re-querying the request.
	RequestedScopes []string `json:"requested_scopes,omitempty"`

	// ChooserGroupID is the active session cookie's chooser-group
	// identifier. The HTTP layer populates it from the session
	// cookie when starting an interaction whose hint matrix routed
	// to the chooser; the orchestrator forwards it through
	// [BeginInput.ChooserGroupID] / [ContinueInput.ChooserGroupID]
	// so the built-in chooser interaction can enumerate live
	// accounts without re-reading the cookie. Empty for chains
	// that do not include the chooser interaction.
	ChooserGroupID string `json:"chooser_group_id,omitempty"`

	// ChooserSelectedSessionID is the SessionID the user picked at
	// the built-in account chooser screen. Populated by the
	// orchestrator from the chooser submission's "session_id"
	// field on a successful chooser Continue; the HTTP layer reads
	// it at terminal-tick time to plan a [sessions.EstablishSwitch]
	// (or a rotation of the picked session when factors ran) rather
	// than a [sessions.EstablishIssue], so the cookie rebinds within
	// the existing chooser group rather than starting a new one.
	// Empty for any chain that did not run the chooser.
	ChooserSelectedSessionID string `json:"chooser_selected_session_id,omitempty"`

	// ChooserBoundSubject reports whether the built-in chooser
	// interaction's most recent Result actively bound a subject. Set
	// only when [recordInteractionResult] observes a chooser result
	// with a non-empty Subject; the chooser self-skip path (no
	// active group) records a marker entry in
	// [State.InteractionsRun] without flipping this flag. The
	// orchestrator's PhaseBeforeAuthn dispatch reads it to plan the
	// LoginFlow from the picked session ([Input.ChooserPick]) — a flag
	// that is true only after the chooser screen actually picked an
	// account.
	ChooserBoundSubject bool `json:"chooser_bound_subject,omitempty"`

	// ChooserAddAccount reports that this interaction was started from
	// the chooser prompt's AddAccountURL. The HTTP layer sets it only
	// after resolving an active session whose chooser group matches the
	// internal add-account marker in the authorization request. Terminal
	// session establishment reads the flag to plan a
	// [sessions.EstablishAddAccount] rather than a
	// [sessions.EstablishIssue] for a different-subject fresh login.
	ChooserAddAccount bool `json:"chooser_add_account,omitempty"`

	// ChooserAddAccountGroupID is the chooser group that an
	// AddAccountURL-derived fresh login should join after authentication
	// succeeds. It is separate from ChooserGroupID because that field
	// also tells the built-in chooser interaction to render; add-account
	// flows must run the authenticator chain instead.
	ChooserAddAccountGroupID string `json:"chooser_add_account_group_id,omitempty"`

	// ConsentAutoGranted reports that the HTTP layer marked consent as
	// run because the first-party policy grants it on the subject's
	// behalf, not because a cached grant covers the request. The
	// orchestrator does not read it; the terminal step skips the
	// cached-grant re-check and audits the first-party auto-grant.
	ConsentAutoGranted bool `json:"consent_auto_granted,omitempty"`

	// ApprovedScopes is the scope subset the user accepted at the
	// consent screen, recorded from the most recent
	// [interaction.Result.Scope] the orchestrator observed. The
	// terminal [Tick] result echoes the value so the HTTP layer can
	// mint the authorization code with the approved scope rather
	// than the full requested set.
	ApprovedScopes []string `json:"approved_scopes,omitempty"`

	// ScopeApprovalRecorded reports that a consent-shaped Interaction
	// answered during this attempt, so [ApprovedScopes] is the user's
	// decision rather than "no ceremony ran". The two cannot be told
	// apart from ApprovedScopes alone: an approval of nothing and an
	// absent ceremony both leave it empty, and the HTTP layer's
	// fallback for an absent ceremony is the full requested scope set.
	//
	// It is also what makes the ceremony authoritative over the scope
	// names it presented: a grant amendment driven by an answered
	// consent screen removes the presented-but-declined scopes rather
	// than only adding the approved ones.
	ScopeApprovalRecorded bool `json:"scope_approval_recorded,omitempty"`

	// CompletedStepKinds records which [LoginFlow] step kinds have
	// run during this attempt. The slice is the dedup unit for [LoginFlowRule]
	// re-evaluation: a rule whose Then.Kind is already present is
	// skipped on subsequent passes so the same step cannot run twice
	// in a chain. The dedup invariant defends against timing-oracle
	// attacks where an attacker repeatedly triggers the same Step to
	// extract per-attempt timing.
	CompletedStepKinds []string `json:"completed_step_kinds,omitempty"`

	// RiskScoreCached is the orchestrator's one-shot evaluation of
	// [Config.LoginFlow.Risk] at chain start. [RiskScoreNone] means
	// "no signal available or no LoginFlow / no Risk configured".
	// The cached value is the typed [RiskScore] so a rule predicate
	// `score >= threshold` works uniformly across the
	// orchestrator-cached and embedder-supplied paths.
	// The orchestrator MUST NOT re-call [LoginFlow.Risk] once a
	// non-zero score is cached: external risk APIs are paid, and
	// the budget invariant is that a rule predicate sees the same
	// score for the lifetime of the attempt.
	RiskScoreCached RiskScore `json:"risk_score_cached,omitempty"`

	// AcceptLanguage is the verbatim Accept-Language header of the
	// request that started the chain. The HTTP layer populates it when
	// initialising the chain; the orchestrator forwards it to
	// [LoginFlowContext.AcceptLanguage] so a rule predicate reading the
	// public [op.ClientHints] sees the same value the ACR resolver
	// assembles from the terminal request. Empty when the request did
	// not carry the header.
	AcceptLanguage string `json:"accept_language,omitempty"`

	// NewDeviceCached is the device-familiarity verdict the one-shot
	// [Config.LoginFlow.Risk] consult reported through
	// [RiskOutcome.NewDevice]. False when no assessor is configured or
	// the assessor did not set it.
	//
	// The library owns no device-trust state of its own — no cookie, no
	// fingerprint store — so the signal can only come from the
	// embedder's assessor, and it is cached for the lifetime of the
	// attempt for the same reason the risk score is: a predicate must
	// not see it change between passes.
	NewDeviceCached bool `json:"new_device_cached,omitempty"`

	// RiskRequiredFactors is the OR-set of [FactorType] candidates the
	// one-shot [Config.LoginFlow.Risk] consult demanded through
	// [RiskOutcome.RequiredFactors]. Empty when the assessor returned
	// [RiskAllow], named no candidate, or no assessor is configured.
	//
	// The set is a *pending obligation*, not a filter: the chain may
	// not reach [PhaseAfterAuthn] until one of the listed factor types
	// appears in [State.Factors]. Recording it on State (rather than
	// acting on it at the consult site) is what lets the obligation
	// survive the prompt/submission round trips between the consult at
	// chain start and the grant decision at the end.
	RiskRequiredFactors []FactorType `json:"risk_required_factors,omitempty"`

	// ActiveStepKind is the [LoginFlowStep.Kind] of the active
	// LoginFlow step, or "" when no LoginFlow step is mid-ceremony.
	// The orchestrator uses it to route a submission back through the
	// per-step authenticator and to append to [CompletedStepKinds]
	// once the step's Result lands.
	ActiveStepKind string `json:"active_step_kind,omitempty"`

	// PendingOneOfKind is the kind of the one-of step in progress: its
	// factor choice is outstanding, or the factor it settled on has not
	// completed yet. Empty otherwise.
	PendingOneOfKind string `json:"pending_one_of_kind,omitempty"`

	// OfferedFactorKinds is the set of inner step kinds the pending one-of
	// step offered; a factor choice is accepted only from this set. Once a
	// choice is accepted it narrows to the chosen kind, so a retry of that
	// factor resumes it rather than offering the choice again.
	OfferedFactorKinds []string `json:"offered_factor_kinds,omitempty"`

	// SkippedStepKinds records the one-of step kinds skipped during this
	// attempt because the subject had none of their factors enrolled and
	// the step's policy was [UnenrolledSkip]. A skipped step is not
	// completed: it contributes nothing to the level or amr.
	SkippedStepKinds []string `json:"skipped_step_kinds,omitempty"`

	// ReauthRequired reports that this authorization request may not
	// be served from the authentication the entry session already
	// carries: the relying party asked for prompt=login, the session
	// is older than max_age (max_age=0 included), or its recorded ACR
	// does not satisfy the requested authentication context. The HTTP
	// layer sets the flag when it starts the chain; the orchestrator
	// treats it as "the inherited [State.Subject] identifies the user
	// but does not stand in for a credential".
	//
	// Two dispatch decisions read it, and both would otherwise be
	// short-circuited by a subject the chain never bound itself:
	//
	//   - The LoginFlow seam runs Primary whenever the flag is set and
	//     Primary has not completed during this attempt, instead of
	//     inferring "already authenticated" from a non-empty Subject.
	//   - The built-in chooser's skip of [PhaseAuthn] does not apply,
	//     so picking an account re-enters the factor chain rather than
	//     inheriting the picked session's assurance verbatim.
	//
	// The flag is deliberately not derived inside the orchestrator:
	// max_age / acr_values / prompt live on the authorization request,
	// which the orchestrator never sees.
	ReauthRequired bool `json:"reauth_required,omitempty"`

	// FreshAuthDemanded reports that the authorization request itself asked
	// for a fresh authentication: prompt=login, an acr the session does not
	// satisfy, or max_age, which counts even with no OP session to exceed
	// it. A plain first sign-in leaves it false although the chain must
	// still authenticate the user. The HTTP layer sets it at chain start.
	FreshAuthDemanded bool `json:"fresh_auth_demanded,omitempty"`

	// Registration reports that the relying party asked for account
	// creation (prompt=create). The HTTP layer sets it when it starts the
	// chain; the LoginFlow seam then runs the flow's Registration step in
	// place of Primary until Registration itself completes, and never
	// hands that step a subject. A flow without a Registration step ends
	// such a chain with [ErrInvalidStep].
	Registration bool `json:"registration,omitempty"`

	// EntryAuthn is the authentication of the session the chain took
	// its [State.Subject] from. The HTTP layer records it only when that
	// session may serve the request; [Orchestrator.AuthContext] folds it
	// into every view of the attempt's authentication while it stands.
	EntryAuthn *EntryAuthn `json:"entry_authn,omitempty"`

	// ACRValues is the OIDC Core 1.0 §3.1.2.1 acr_values request
	// parameter forwarded from the authorize request, in arrival order.
	// The HTTP layer populates it when initialising the chain so a
	// LoginFlow rule predicate (e.g., [op.RuleACR]) can implement
	// step-up against the requested ACR list. Empty when the request
	// did not carry the parameter.
	ACRValues []string `json:"acr_values,omitempty"`

	// RedirectPending is the outstanding browser round trip of the active
	// redirect step, or nil when none is outstanding. It is server-side
	// only: nothing in it may reach the browser.
	RedirectPending *RedirectPending `json:"redirect_pending,omitempty"`

	// Outbound is the validated authorization URL a redirect step's Begin
	// produced. It is set only on the State [Orchestrator.Tick] returns and
	// is never persisted; the HTTP layer sends the browser there after
	// persisting the State.
	Outbound string `json:"-"`
}

// RedirectPending is the server-side half of a redirect step's round
// trip: what the callback must match and what the Redirector needs to
// finish the upstream exchange.
type RedirectPending struct {
	// Kind is the step kind the outbound was issued for.
	Kind string `json:"kind"`

	// StateHash is SHA-256 of the state the outbound URL carried.
	StateHash []byte `json:"state_hash"`

	// CodeVerifier is the PKCE verifier whose S256 challenge the outbound
	// URL carried.
	CodeVerifier string `json:"code_verifier"`

	// IssuedAt is when the outbound URL was issued.
	IssuedAt time.Time `json:"iat"`

	// ExpiresAt is when a callback for this outbound stops being accepted.
	ExpiresAt time.Time `json:"exp"`

	// Claimed is set once a callback has matched; the pending is then
	// spent and only the Tick that runs the Callback may use it.
	Claimed bool `json:"claimed,omitempty"`
}

// redirecting reports whether s carries an outbound URL the HTTP layer
// must send the browser to instead of rendering a Step.
func (s State) redirecting() bool { return s.Outbound != "" }

// RemoteIPString renders [State.RemoteIP] for the surfaces that carry
// the address as a string: the public [op.ClientHints.RemoteIP] a rule
// predicate reads, and the audit event's IP field.
//
// It exists because [netip.Addr.String] renders the zero value as the
// literal "invalid IP" — a plausible-looking but meaningless address
// that a predicate comparing against a real one cannot tell from a
// resolution failure, and that lands verbatim in an audit trail. Both
// surfaces document the unresolvable case as the empty string, so the
// conversion is guarded in one place rather than at each call site.
func (s State) RemoteIPString() string {
	if !s.RemoteIP.IsValid() {
		return ""
	}
	return s.RemoteIP.String()
}

// Input is the per-tick payload the HTTP layer hands to
// [Orchestrator.Tick]. The orchestrator does no clock reads of its
// own; [Input.Now()] is the single source of "current time" for a tick,
// so a deterministic [Clock] in tests yields a deterministic chain
// run.
type Input struct {
	// Submission carries the SPA's form post, or nil when the tick
	// is the first call of an attempt (no prompt outstanding).
	Submission *interaction.FormSubmission

	// Now is the wall-clock time for this tick. The HTTP layer
	// reads it from the configured [Clock] and passes it through
	// so the orchestrator never calls [time.Now()] directly.
	Now time.Time

	// ChooserPick reads the session the account chooser bound on st and
	// returns its authentication when that session may serve the
	// request, or nil when it may not or cannot be read. A nil return,
	// or a nil ChooserPick, re-authenticates the bound subject.
	ChooserPick func(ctx context.Context, st State) *EntryAuthn

	// Callback carries a browser's return to a redirect step's callback,
	// or nil. The HTTP layer sets it only after [Orchestrator.ClaimCallback]
	// accepted the same arrival and the claim was persisted.
	Callback *CallbackArrival
}

// CallbackArrival is a browser's return to the OP callback of a redirect
// step.
type CallbackArrival struct {
	// Kind is the step kind named by the callback path.
	Kind string

	// State is the "state" query parameter.
	State string

	// Query is the callback query, unmodified.
	Query url.Values
}

// Sentinel errors returned by [Orchestrator.Tick]. Callers compare
// against these via errors.Is; the orchestrator wraps them with
// %w-style context only when an upstream verifier emits a structured
// failure that the HTTP layer needs to surface.
var (
	// ErrChainComplete is returned by [Tick] when called with a
	// [State] already in [PhaseDone]. It signals a programming bug
	// in the caller: the HTTP layer is meant to stop driving the
	// orchestrator after the terminal step.
	ErrChainComplete = errors.New("authn: chain already complete")

	// ErrInvalidStateRef is returned when a [interaction.FormSubmission]
	// carries a StateRef that fails [StateRefSigner.Verify]. The
	// HTTP layer treats it as a hard error; the SPA is expected to
	// restart the attempt.
	ErrInvalidStateRef = errors.New("authn: invalid stateref")

	// ErrRiskDenied is returned when the configured
	// [RiskAssessor] returns [RiskDeny] at any stage. The
	// HTTP layer surfaces a fixed error response; the assessor's
	// reason flows to the audit log only.
	ErrRiskDenied = errors.New("authn: risk denied")

	// ErrNoEligibleAuthenticator is returned when, at
	// [PhaseAuthn], no declared step can satisfy a risk-required
	// factor set. The HTTP layer surfaces a fixed error response.
	ErrNoEligibleAuthenticator = errors.New("authn: no eligible authenticator")

	// ErrInvalidStep is returned when an [Authenticator] or
	// [Interaction] returns a [interaction.Step] with neither Prompt nor
	// Result populated. The orchestrator rejects the bad return so
	// a misbehaving authenticator cannot stall the chain.
	ErrInvalidStep = errors.New("authn: invalid step")

	// ErrPromptType is returned when an [Authenticator] or [Interaction]
	// emits a prompt whose Type the interaction record cannot hold, see
	// [MaxPromptTypeLen].
	ErrPromptType = errors.New("authn: prompt type must be at most 64 characters of valid UTF-8 without a NUL byte")

	// ErrSubjectMismatch is returned when a factor's
	// [interaction.Result] names a subject other than the one an
	// earlier factor or the account chooser already bound in this
	// chain. Switching accounts mid-chain would let the session carry
	// one user's factors under another user's subject. It wraps
	// [ErrFactorAbort]: the submission ends the attempt, not the server.
	ErrSubjectMismatch = fmt.Errorf("authn: factor result names a different subject: %w", ErrFactorAbort)

	// ErrReauthNotPerformed is returned by the terminal tick when
	// [State.ReauthRequired] was set but the chain reached its end
	// without a single factor having run. The request asked for a
	// fresh authentication (prompt=login, max_age, unsatisfied
	// acr_values) and the terminal Result would otherwise carry the
	// interaction's creation time as auth_time with an empty amr —
	// an authentication nobody performed. This is the structural
	// backstop behind the per-surface dispatch rules: a future edit
	// that lets an inherited subject short-circuit the chain fails
	// closed here instead of minting a code.
	ErrReauthNotPerformed = errors.New("authn: fresh authentication required but no factor ran")

	// ErrFactorRetry signals a rejected credential the orchestrator
	// re-prompts; the declaration is [opauthn.ErrFactorRetry].
	ErrFactorRetry = opauthn.ErrFactorRetry

	// ErrAAL3RequiresUV is returned by [Orchestrator.Tick] when an
	// authenticator that reports [AAL3] completes a Continue without the
	// user-verification bit set on its
	// [interaction.Result.UserVerified]. NIST SP 800-63B AAL3 requires
	// user verification: a passkey assertion that did not perform UV
	// cannot satisfy AAL3. The orchestrator surfaces this as a
	// chain-fatal error so the HTTP layer rejects the attempt rather
	// than minting a session at a higher AAL than the factor actually
	// achieved. It wraps [ErrFactorAbort] so the rejection renders as a
	// 4xx.
	ErrAAL3RequiresUV = fmt.Errorf("authn: AAL3 factor requires user verification: %w", ErrFactorAbort)

	// ErrFactorAbort marks a terminal, user-input-driven factor failure
	// that the HTTP layer renders as a 4xx (not a 500); the declaration is
	// [opauthn.ErrFactorAbort]. Per-factor adapters and built-in
	// interactions wrap their terminal sentinels with it so
	// internal/authorizeendpoint can dispatch on the authn-level class
	// without importing each factor's sentinels.
	ErrFactorAbort = opauthn.ErrFactorAbort

	// ErrFactorDenied is the [ErrFactorAbort] refinement a factor returns
	// when the user declined; the HTTP layer ends the authorization with
	// access_denied. The declaration is [opauthn.ErrFactorDenied].
	ErrFactorDenied = opauthn.ErrFactorDenied

	// ErrSubmissionRejected is returned when a
	// [interaction.FormSubmission] violates the
	// [interaction.FieldSpec] constraints the outstanding prompt
	// declared: a required field missing or empty, a value outside the
	// declared MinLen / MaxLen bounds, a value the declared Pattern
	// does not match, or more entries than the prompt asked for. The
	// orchestrator rejects before any [Authenticator] / [Interaction]
	// method runs, so a factor never has to defend against input its
	// own prompt already ruled out.
	//
	// It wraps [ErrFactorAbort] so the HTTP layer renders a 4xx: the
	// submission cannot have come from the prompt as rendered, which is
	// terminal for this attempt, but the user can start a fresh one.
	ErrSubmissionRejected = fmt.Errorf("authn: submission rejected: %w", ErrFactorAbort)

	// ErrCaptchaExhausted is returned when the [CaptchaVerifier] has
	// rejected the maximum number of tokens the orchestrator accepts
	// for one attempt. The chain terminates instead of re-emitting the
	// challenge forever: a verifier that never succeeds would otherwise
	// leave the user with no reachable factor. It wraps
	// [ErrFactorAbort] so the HTTP layer renders a 4xx rather than a
	// 5xx — the condition is terminal for this attempt but the user can
	// start a fresh one.
	ErrCaptchaExhausted = fmt.Errorf("authn: captcha challenge exhausted: %w", ErrFactorAbort)

	// ErrFactorLocked is the [ErrFactorAbort] refinement a factor wraps
	// when the brute-force gate — its own per-record LockedUntil stamp or
	// the shared cross-factor counter — is what terminated the attempt.
	// It exists so the orchestrator can tell a lockout apart from every
	// other terminal abort without importing each factor's sentinels,
	// which is what lets [AttemptLocked] reach the
	// [LoginAttemptObserver] feed. Wrapping it keeps the HTTP rendering
	// unchanged: dispatch on [ErrFactorAbort] still matches.
	ErrFactorLocked = fmt.Errorf("authn: factor locked: %w", ErrFactorAbort)

	// ErrFactorNotEnrolled is the [ErrFactorAbort] refinement a factor
	// returns when the subject has no usable enrolment for it (no record,
	// or one never confirmed). The factor is skipped for no one: the attempt
	// ends as a user-side 4xx rather than a server fault, and a rule that
	// demands the factor never silently falls back to the primary alone.
	ErrFactorNotEnrolled = fmt.Errorf("authn: factor not enrolled: %w", ErrFactorAbort)

	// ErrCredentialRejected marks a terminal factor error that follows an
	// evaluated, rejected submission: the wrong guess that engaged the
	// brute-force lock, the one that made a factor reset required, or a
	// submission against a code already redeemed. A factor wraps it
	// alongside its terminal sentinel so the orchestrator files that guess
	// as a credential failure, exactly as it files an [ErrFactorRetry]
	// guess, while a refusal issued before anything was evaluated stays a
	// plain [ErrFactorLocked].
	ErrCredentialRejected = errors.New("authn: credential rejected")
)
