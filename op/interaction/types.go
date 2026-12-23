package interaction

import "time"

// OIDC `prompt` request parameter values (OpenID Connect Core 1.0
// §3.1.2.1). The constants are exported so callers parsing or
// asserting against the request value can do so without a stringly-
// typed copy.
// Note: these names live in a different namespace from
// [Prompt.Type] (which uses dotted prefixes like "auth.password").
// Sharing constants between the two would have been ambiguous; the
// orchestrator keeps them deliberately separate.
const (
	// PromptLogin is the "login" value of the OIDC prompt parameter:
	// the RP asks the OP to re-authenticate the user.
	PromptLogin = "login"

	// PromptConsent is the "consent" value of the OIDC prompt
	// parameter: the RP asks the OP to re-prompt for consent.
	PromptConsent = "consent"

	// PromptSelectAccount is the "select_account" value of the OIDC
	// prompt parameter: the RP asks the OP to surface an account
	// chooser.
	PromptSelectAccount = "select_account"

	// PromptNone is the "none" value of the OIDC prompt parameter:
	// the RP asks the OP to complete silently or fail with one of
	// the *_required errors.
	PromptNone = "none"

	// PromptCreate is the "create" value of the OIDC prompt parameter
	// (OpenID Connect Prompt Create 1.0): the RP asks the OP to start
	// with account creation rather than login. Accepted only when the
	// OP's LoginFlow declares a Registration step.
	PromptCreate = "create"
)

// Prompt is the unit of UI an [op.Authenticator] or [op.Interaction]
// returns. The SPA reads Prompt verbatim; the [PromptData] type
// projection determines which concrete fields are safe to expose.
// Prompt.Type follows these namespace rules:
//   - "auth.*"        — Authenticator-emitted prompts ("auth.password",
//     "auth.totp", "auth.email_otp.send", "auth.email_otp.verify",
//     "auth.passkey", "auth.recovery_code", "auth.choose_factor",
//     "auth.<myorg>.<factor>.*").
//   - "consent.*"     — consent screens ("consent.scope").
//   - "captcha"       — bot-detection prompt.
//   - "interaction.*" — orchestrator-driven non-authn prompts
//     (select_account etc.).
//   - "<myorg>.*"     — user-extension prompts. The first dotted token
//     MUST be the org identifier so library-reserved names do not
//     collide.
//
// The OIDC `prompt` request parameter ("none" / "login" / "consent" /
// "select_account") lives in a different namespace; the prefix rule
// keeps the two from colliding when a custom factor is added.
type Prompt struct {
	// Type is the prompt identifier. See the namespace rules above. It is
	// at most 64 characters of valid UTF-8 without a NUL byte; a step that
	// returns any other ends the sign-in with a server error.
	Type string `json:"type"`

	// Data is the typed payload for this prompt. The concrete type
	// is fixed one-to-one by Prompt.Type; see the [PromptData]
	// implementations for the mapping.
	Data PromptData `json:"data,omitempty"`

	// Inputs is the form fields the SPA renders. Empty means the
	// prompt is informational (e.g., a captcha that completes via
	// the upstream JS SDK without an explicit form submission).
	Inputs []FieldSpec `json:"inputs,omitempty"`

	// StateRef is an opaque continuation token the SPA echoes back
	// in the next [FormSubmission]. The orchestrator binds it to:
	//  - the interaction uid (cross-uid replay rejected),
	//  - the [op.Authenticator] / [op.Interaction] instance
	//  (cross-factor reuse rejected),
	//  - a short TTL (default 10 minutes; expiry restarts the
	//  factor),
	//  - single-use semantics (a successful Continue invalidates
	//  it).
	// StateRef MUST NOT carry plaintext secrets (OTP codes, TOTP
	// shared secrets, recovery codes, email OTP codes) — the rule
	// applies even when the value is HMAC-signed. Implementations
	// may back StateRef with an HMAC-signed payload or a server-side
	// store; either is acceptable as long as all of the bindings
	// above hold.
	StateRef string `json:"state_ref"`

	// CSRFToken is the per-render value of the __Host-oidc_csrf
	// cookie. The orchestrator stamps it before invoking
	// [Driver.Render] so a server-rendered HTML driver can echo it
	// into a hidden form field; on submission the endpoint accepts
	// the value through either an X-CSRF-Token header (the SPA
	// pattern) or a "csrf_token" form field (the SSR pattern).
	// The field is empty for non-prompt-stage flows that the
	// orchestrator does not protect with the double-submit pattern.
	//
	// This field is the only way a JSON-mode SPA obtains the value:
	// the cookie is set HttpOnly with no option to relax it, so
	// document.cookie cannot see it. Read the token here and echo it
	// back in the X-CSRF-Token header. Keeping the cookie half of the
	// pair unreadable to script is what makes the double-submit
	// meaningful — a token an injected script could read is a token
	// it could also replay.
	CSRFToken string `json:"csrf_token,omitempty"`

	// Locale is the BCP 47 tag the OP resolved for this prompt
	// through the locale priority chain (PreferredLocaleStore →
	// ui_locales → __Host-oidc_locale cookie → Accept-Language →
	// default). The orchestrator stamps it before [Driver.Render]
	// so SPAs can set <html lang="..."> and pick translation
	// bundles without re-running the chain. The chain always
	// terminates at the configured default, so the field is
	// populated whenever the resolver is wired; an empty value
	// means the orchestrator was constructed without a resolver
	// (e.g. unit tests).
	Locale string `json:"locale,omitempty"`

	// UILocalesHint is the RP's `ui_locales` request parameter,
	// split on whitespace. Empty when the RP did not supply one.
	// SPAs that override the resolver consult this list directly;
	// most SPAs ignore it and use [Locale] instead.
	UILocalesHint []string `json:"ui_locales_hint,omitempty"`

	// LocalesAvailable is the registered locale list, equal to the
	// discovery `ui_locales_supported` value at construction time.
	// SPAs use it to build a language picker without re-fetching
	// discovery on every prompt. Empty when the orchestrator was
	// constructed without a resolver.
	//
	// The OP does not receive the pick — the picker is part of the UI
	// this Driver owns. To make a choice outlive the prompt, post it to
	// an endpoint of your own and persist it with
	// [op.Provider.SetLocaleCookie], which writes the cookie the
	// resolver reads on the next request.
	LocalesAvailable []string `json:"locales_available,omitempty"`

	// Error, when non-nil, reports that the submission that produced
	// this prompt was rejected. It is a one-shot notice: the next prompt
	// built from a fresh request (including a GET of the same state)
	// carries none.
	//
	// Stable since v1.5.
	Error *PromptError `json:"error,omitempty"`
}

// PromptErrorCredentialsRejected is the [PromptError.Code] for a rejected
// credential submission (wrong password, wrong code). It is the same
// code whether the account exists or not.
//
// Stable since v1.5.
const PromptErrorCredentialsRejected = "credentials_rejected"

// PromptError is the notice a [Prompt] carries after a rejected
// submission. Code comes from a closed set (see
// [PromptErrorCredentialsRejected]); a client should treat an unknown
// code as a generic failure.
//
// Stable since v1.5.
type PromptError struct {
	// Code is the stable machine-readable identifier.
	Code string `json:"code"`

	// Message is Code's text in [Prompt.Locale]. Empty when the OP was
	// built without a locale resolver; renderers then fall back on Code.
	Message string `json:"message,omitempty"`
}

// PromptErrorMessageKey returns the i18n catalogue key for the message of
// code, or "" for a code outside the closed set.
//
// Stable since v1.5.
func PromptErrorMessageKey(code string) string {
	switch code {
	case PromptErrorCredentialsRejected:
		return "auth.error.credentials_rejected"
	default:
		return ""
	}
}

// Step is the discriminated union an [op.Authenticator] /
// [op.Interaction] returns from Begin / Continue. Exactly one of
// Prompt or Result is populated; an empty Step is invalid and the
// orchestrator rejects it.
type Step struct {
	// Prompt, when non-nil, instructs the orchestrator to render
	// another screen and await the SPA's submission.
	Prompt *Prompt

	// Result, when non-nil, signals the factor (or interaction) is
	// complete.
	Result *Result

	// Scratch is opaque per-attempt state the orchestrator persists
	// alongside [Prompt] and feeds back to [op.Authenticator.Continue]
	// via [op.ContinueInput.Scratch] on the next submission. The
	// Driver never sees Scratch; it is round-tripped server-side
	// through the orchestrator's state blob only.
	// Scratch is meaningful only on Prompt steps. Stateless factors
	// (TOTP, password, recovery code) leave it nil; factors that
	// need to remember per-ceremony state across the
	// Begin → Continue boundary (e.g. a WebAuthn assertion session
	// bearing the challenge and allowed credential IDs) populate it.
	// On a Result step Scratch is ignored and the orchestrator clears
	// the persisted slot.
	Scratch []byte `json:"-"`
}

// Result reports a successful factor or interaction completion. For
// [op.Interaction], Subject is the empty string because the subject
// is already bound by the time the interaction runs — with the
// singular exception of the built-in account chooser, which sets
// Subject to the picked session's subject so the orchestrator can
// short-circuit the factor chain.
type Result struct {
	// Subject is the OP-internal identifier the factor authenticated.
	// Empty for [op.Interaction] returns. The built-in account
	// chooser is the singular exception: it is allowed to populate
	// Subject so the orchestrator can treat the picked session as
	// authoritatively bound. User-extension Interactions MUST leave
	// Subject empty; the orchestrator gates the "propagate Subject
	// from Interaction" branch on the chooser's reserved name.
	//
	// Once an earlier factor or the chooser has bound the subject, a
	// factor that returns a different non-empty Subject ends the
	// chain with an error; it may return the bound subject or leave
	// the field empty. A primary step handed an empty Subject MUST name
	// one, or the attempt ends with an error.
	Subject string

	// AuthTime is the wall-clock time at which the factor confirmed
	// the user. Implementations read it from
	// [op.BeginInput.AuthTime] or the orchestrator [op.Clock];
	// direct [time.Now()] calls are forbidden by depguard.
	//
	// Zero asserts no time: the attempt keeps the one it has, its start or
	// an earlier factor's. A redirect step's callback MUST set it. A time
	// later than now plus 60 seconds ends the attempt with a 4xx, and so
	// does one earlier than the start of the attempt minus 60 seconds when
	// the request demanded a fresh sign-in (prompt=login, max_age, or an
	// acr the session does not meet).
	AuthTime time.Time

	// Scope is the scope subset the user approved, returned by the
	// built-in consent interaction or by an [op.Interaction] that answers
	// for consent. The last answer decides the scopes of the grant and the
	// authorization code. Nil gives no answer; an empty non-nil slice
	// approves nothing. Authenticator factors leave it nil.
	//
	// The slice may name requested scopes only, and has to contain every
	// requested scope the user cannot refuse: "openid", and each scope
	// registered as Required in [op.WithScope]. Any other answer is
	// refused with a 400. The interaction stays open: an answer to its
	// prompt can be submitted again, and an interaction that answers from
	// Begin is asked again when the page is reloaded.
	Scope []string

	// UserVerified is the WebAuthn-equivalent UV bit observed on the
	// most recent assertion. The passkey authenticator populates it
	// from the parsed credential's flags; every other authenticator
	// leaves it false. The orchestrator reads it on the way to
	// [authn.Factor.UserVerified] so the RFC 8176 "hwk" / "swk"
	// choice in [authn.Factor.AMRValue] reflects the assertion's
	// real UV bit rather than a process-local cache. The
	// field is request-scoped: it is meaningful only on the Step
	// that produces it and is dropped once the orchestrator records
	// the [authn.Factor].
	UserVerified bool
}

// FormSubmission is the SPA's reply to a [Prompt]. The orchestrator
// validates Values against the [FieldSpec] list of the prompt it
// issued before dispatching to [op.Authenticator.Continue]: every
// declared field's Required / MinLen / MaxLen / Pattern constraint is
// applied, and the total Values size and field count are capped to
// prevent denial-of-service through oversized submissions. A
// submission that violates any of them is refused before the
// authenticator or interaction runs.
type FormSubmission struct {
	// StateRef is the [Prompt.StateRef] from the prompt that
	// produced this submission. The orchestrator validates it
	// matches the active factor's continuation token.
	StateRef string `json:"state_ref"`

	// Values are the SPA-supplied form values keyed by
	// [FieldSpec.Name]. The orchestrator enforces size limits;
	// callers MUST treat the map as read-only.
	Values map[string]string `json:"values,omitempty"`
}
