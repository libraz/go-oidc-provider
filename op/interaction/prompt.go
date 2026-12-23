package interaction

import (
	"fmt"
	"time"
)

// PromptData is the sealed interface implemented by every concrete
// prompt-data type the library exposes. The set is closed by design
// : the orchestrator must be
// able to enumerate which fields can leak to the SPA, and an open
// `map[string]any` escape hatch would forbid that audit. New
// PromptData shapes ship with the library; user-extension factors and
// interactions consume one of the existing shapes (most often a
// [FieldSpec]-driven Inputs slice on a built-in PromptData) or, when
// they truly need new state, contribute a typed shape upstream.
// Sealing pattern: the interface declares an unexported
// isPromptData method that only types in this package can satisfy.
// The following will not compile in user code because the method is
// unexported:
//
//	type ForeignPromptData struct{}
//	func (ForeignPromptData) isPromptData() {} // cannot — method is unexported in interaction
//	var _ interaction.PromptData = ForeignPromptData{}  // compile error
type PromptData interface {
	isPromptData()
}

// PasswordPromptData backs Prompt.Type "auth.password".
type PasswordPromptData struct {
	// UsernameHint is the login_hint passthrough; "" when not
	// provided. The SPA pre-fills the username field from it.
	//
	// While IDTokenHintLocked is set it is instead the username of the
	// account IDTokenHintSub names, and "" when the OP does not know it or
	// it holds a Unicode direction control; the user then types it.
	// It is always "" when claims.id_token.sub alone names the account:
	// anybody can write that claim, and echoing login_hint would confirm
	// which username belongs to the sub.
	//
	// Without the lock it may hold Unicode direction controls; show it
	// through [DisplayText].
	UsernameHint string `json:"username_hint"`

	// IDTokenHintSub is the sub the request asks for, through a verified
	// id_token_hint or claims.id_token.sub, as the requesting client sees
	// it. Omitted when the request names nobody, or names several accounts
	// in claims.id_token.sub.values; those do not lock the sign-in.
	//
	// Stable since v1.6.
	IDTokenHintSub string `json:"id_token_hint_sub,omitempty"`

	// IDTokenHintLocked reports that only the account IDTokenHintSub names
	// can complete this sign-in. A front end shows a non-empty UsernameHint
	// read-only, as the account being signed in to, and leaves the username
	// field editable when UsernameHint is "". The OP enforces the lock
	// whatever is submitted.
	//
	// Stable since v1.6.
	IDTokenHintLocked bool `json:"id_token_hint_locked,omitempty"`
}

func (PasswordPromptData) isPromptData() {}

// TOTPPromptData backs Prompt.Type "auth.totp".
type TOTPPromptData struct {
	// AttemptsRemaining is the number of failed submissions left
	// before the factor locks, the lower of every counter that can
	// lock it. Zero means none remain or no count is known.
	AttemptsRemaining int `json:"attempts_remaining"`
}

func (TOTPPromptData) isPromptData() {}

// EmailOTPSendPromptData backs Prompt.Type "auth.email_otp.send".
// The struct carries no public fields; the email address is collected
// through [Prompt.Inputs] so the SPA renders an opaque text field.
type EmailOTPSendPromptData struct{}

func (EmailOTPSendPromptData) isPromptData() {}

// EmailOTPVerifyPromptData backs Prompt.Type "auth.email_otp.verify".
type EmailOTPVerifyPromptData struct {
	// MaskedEmail is the destination address with privacy-preserving
	// masking applied (e.g., "a***@e***"). The full address never
	// leaves the orchestrator. It may hold Unicode direction controls;
	// show it through [DisplayText].
	MaskedEmail string `json:"masked_email"`

	// ExpiresAt is the wall-clock time at which the issued code
	// stops being acceptable. The SPA renders a countdown.
	ExpiresAt time.Time `json:"expires_at"`
}

func (EmailOTPVerifyPromptData) isPromptData() {}

// PasskeyPromptData backs Prompt.Type "auth.passkey".
// Challenge and AllowCredentials must be exposed to the SPA verbatim
// because WebAuthn consumes them in the browser. The orchestrator
// guarantees Challenge is freshly generated per attempt with at least
// 256 bits of crypto/rand entropy, which is what makes verbatim
// exposure safe.
type PasskeyPromptData struct {
	// Challenge is the WebAuthn challenge bytes. Each authorize
	// attempt MUST receive an independent value. On the wire it is
	// standard base64 (padded, "+/" alphabet), as encoding/json renders
	// []byte, not the base64url form WebAuthn uses elsewhere.
	Challenge []byte `json:"challenge"`

	// AllowCredentials is the WebAuthn allowCredentials list. Empty
	// means "discoverable credentials": the browser will choose a
	// resident credential without a username hint.
	AllowCredentials []PasskeyCredentialDescriptor `json:"allow_credentials"`

	// RPID is the relying party identifier the credentials were enrolled
	// under. Pass it as rpId: without it the browser assumes the page's
	// host and finds no credential when the two differ. It is omitted when
	// the authenticator that built the prompt did not state one.
	//
	// Stable since v1.6.
	RPID string `json:"rp_id,omitempty"`

	// UserVerification is the WebAuthn userVerification requirement of the
	// ceremony: "required", "preferred" or "discouraged". Omitted when not
	// stated, which a browser treats as "preferred".
	//
	// Stable since v1.6.
	UserVerification string `json:"user_verification,omitempty"`
}

func (PasskeyPromptData) isPromptData() {}

// PasskeyCredentialDescriptor mirrors the WebAuthn
// PublicKeyCredentialDescriptor structure exposed to navigator.credentials.
// The shape is dictated by the WebAuthn Level 3 specification and is
// therefore copied verbatim from the browser API: any divergence would
// force the SPA into a translation step the orchestrator already does.
type PasskeyCredentialDescriptor struct {
	// ID is the credential identifier as raw bytes. On the wire it is
	// standard base64, as encoding/json renders []byte.
	ID []byte `json:"id"`

	// Type is the WebAuthn credential type. Currently always
	// "public-key"; the WebAuthn spec keeps the field for forward
	// compatibility with future credential kinds.
	Type string `json:"type"`

	// Transports lists the WebAuthn transports the browser may use
	// for this credential ("usb", "nfc", "ble", "internal", "hybrid").
	Transports []string `json:"transports"`
}

// RecoveryCodePromptData backs Prompt.Type "auth.recovery_code".
type RecoveryCodePromptData struct {
	// AttemptsRemaining is the number of failed submissions left
	// before the factor locks, the lower of every counter that can
	// lock it. Zero means none remain or no count is known.
	AttemptsRemaining int `json:"attempts_remaining"`
}

func (RecoveryCodePromptData) isPromptData() {}

// CaptchaPromptData backs Prompt.Type "captcha". The orchestrator
// emits this prompt when [RiskAssessor] or the brute-force counter
// require human verification.
//
// Both fields are copied from the configured captcha verifier when it
// implements op.CaptchaWidgetDescriber, on every path that emits a
// captcha prompt. A verifier that does not describe a widget leaves
// both empty, so a driver MUST treat the pair as optional: an empty
// Provider means "render your own challenge UI", not "the OP failed
// to fill this in".
type CaptchaPromptData struct {
	// Provider is the upstream captcha service identifier.
	// Stable values: "turnstile", "hcaptcha", "recaptcha_v3".
	Provider string `json:"provider"`

	// SiteKey is the public site key registered with the upstream
	// provider. SPA passes it to the provider's client SDK.
	SiteKey string `json:"site_key"`
}

func (CaptchaPromptData) isPromptData() {}

// ClientView is the read-only projection of the requesting client
// the consent template surface receives. It exposes only the fields a
// consent or chooser screen needs to render a recognisable
// affordance, and intentionally omits every secret-bearing or
// otherwise unrelated field of the underlying registration record:
//
//   - client_secret / hashed secret — never exposed
//   - JWKS (raw keys / jwks_uri) — never exposed
//   - contacts / sector_identifier_uri — never exposed
//   - token_endpoint_auth_method, response_types, grant_types,
//     scopes, redirect_uris — irrelevant to consent rendering
//
// Adding a field here widens the template trust boundary: whatever is
// added becomes readable by every consent template an embedder ships,
// including ones rendering attacker-influenced client metadata. Treat
// it as a security decision, not a convenience one.
//
// MetadataDocumentHost and RedirectHost carry attacker-influenced
// strings for a client resolved from a client ID metadata document
// (any host can publish one); templates MUST escape them like ClientID.
//
// In prompt data these strings are as the client supplied them and may hold
// Unicode direction controls (U+202A-U+202E, U+2066-U+2069), which reorder
// the displayed text. A custom Driver MUST show them through [DisplayText],
// and a SPA MUST apply the same replacement. [ConsentTemplateData] carries U+FFFD in their place.
type ClientView struct {
	// ClientID is the registered client_id (RFC 7591 §2).
	ClientID string `json:"client_id"`

	// Name is the human-friendly label (RFC 7591 client_name). May
	// be empty; templates fall back to ClientID in that case.
	Name string `json:"name"`

	// LogoURL is the RFC 7591 logo_uri. May be empty.
	LogoURL string `json:"logo_url"`

	// ClientURI is the RFC 7591 client_uri (homepage). May be empty.
	ClientURI string `json:"client_uri"`

	// PolicyURI is the RFC 7591 policy_uri (privacy policy). May be
	// empty.
	PolicyURI string `json:"policy_uri"`

	// TosURI is the RFC 7591 tos_uri (terms of service). May be
	// empty.
	TosURI string `json:"tos_uri"`

	// MetadataDocumentHost is the host of the client_id URL, with the
	// port when the URL names one (host:port), for a client resolved
	// from a client ID metadata document. Empty for every other client.
	//
	// Experimental: tracks an IETF draft, so the field MAY change in a
	// minor release on a wire-incompatible draft bump.
	MetadataDocumentHost string `json:"metadata_document_host"`

	// RedirectHost is the host of the redirect_uri of this request, for
	// a client resolved from a client ID metadata document. Empty for
	// every other client, whose redirect URIs were vetted at
	// registration.
	//
	// Experimental: tracks an IETF draft, so the field MAY change in a
	// minor release on a wire-incompatible draft bump.
	RedirectHost string `json:"redirect_host"`

	// RedirectLoopback reports that the redirect_uri of this request
	// targets a loopback address, for a client resolved from a client
	// ID metadata document. Templates should warn the user. False for
	// every other client.
	//
	// Experimental: tracks an IETF draft, so the field MAY change in a
	// minor release on a wire-incompatible draft bump.
	RedirectLoopback bool `json:"redirect_loopback"`
}

// ConsentScope is the slim view of an OAuth scope the consent screen
// renders. The struct is intentionally a flat copy of the
// scope-catalog entry: keeping it in this package avoids an import
// cycle through [op.Scope] (the catalog type) while preserving the
// fields the SPA needs to render a consent dialogue.
type ConsentScope struct {
	// Name is the scope identifier (e.g. "openid", "profile").
	Name string `json:"name"`

	// Description is the human-readable summary the SPA shows to
	// the user. The library does not interpret the value beyond
	// echoing it; localisation is the embedder's responsibility.
	Description string `json:"description"`

	// Required reports whether the user cannot deselect the scope: true
	// for "openid" and for a scope registered with op.Scope.Required. An
	// answer that leaves one out is refused.
	Required bool `json:"required"`
}

// ConsentScopePromptData backs Prompt.Type "consent.scope". The SPA
// renders one row per [ConsentScope] in display order.
//
// The serialised payload carries the client projection alongside the
// scope rows: the six [ClientView] fields appear nested under
// "client". Embedders pinning the JSON envelope through golden tests
// must cover them as well as the scope list.
type ConsentScopePromptData struct {
	// Scopes is the list of scopes the user is being asked to grant.
	// Order matches the orchestrator's display order.
	Scopes []ConsentScope `json:"scopes"`

	// Client is the read-only projection of the requesting client.
	// The built-in consent template overlay reads this field; SPAs
	// may also surface the client_name without a separate discovery
	// call.
	Client ClientView `json:"client"`

	// AuthorizationDetails lists the RFC 9396 elements of the request,
	// decoded as sent, with "type" as one of the members. A front end
	// MUST show them (RFC 9396 §3.1) and say that approving grants them
	// all: they are approved or refused as a whole with the request, and
	// approved_scopes does not reach them. The JSON member is absent when
	// the request carries none. Every value comes from the relying party:
	// render it as text. JSON.parse in a browser rounds an integer above
	// 2^53, so a type should carry such a value as a string. Names and
	// values may hold Unicode direction controls, as described at
	// [ClientView]; show those as visible escapes or apply [DisplayText] to
	// each name and string, which JSON.stringify and html/template do not
	// do.
	//
	// Stable since v1.6.
	AuthorizationDetails []map[string]any `json:"authorization_details,omitempty"`

	// Claims lists, by name, the claims the request asks for through the
	// OIDC Core 1.0 §5.5 "claims" parameter that none of Scopes releases. A
	// front end MUST show them and say that approving grants them all: they
	// are approved or refused as a whole with the request, and
	// approved_scopes does not reach them. A claim that one of Scopes
	// releases is not listed; it follows the answer to that scope. The JSON
	// member is absent when there are none. The relying party chooses the
	// names: render them as text, with the Unicode direction controls
	// described at [ClientView] shown as visible escapes or replaced through
	// [DisplayText].
	//
	// Stable since v1.6.
	Claims []string `json:"claims,omitempty"`
}

func (ConsentScopePromptData) isPromptData() {}

// ConsentTemplateData is the data context [TemplateOverlayDriver]
// passes to ConsentTemplate.Execute. Templates reference fields
// via the standard [text/template] dot-notation, e.g.
// {{.Client.Name}} or {{range .Scopes}}{{.Name}}{{end}}.
type ConsentTemplateData struct {
	// Client is the projection of the requesting client_id, with Unicode
	// direction controls in its ID, name and hosts replaced with U+FFFD.
	Client ClientView

	// Scopes is the list of scopes the user is being asked to grant.
	// Order matches the orchestrator's display order.
	Scopes []ConsentScope

	// AuthorizationDetails mirrors
	// [ConsentScopePromptData.AuthorizationDetails]. A template MUST show
	// every member, for example with
	// {{range .AuthorizationDetails}}{{range $name, $value := .}}…{{end}}{{end}}.
	// It is a copy for display: Unicode direction controls in names and
	// strings are replaced with U+FFFD.
	//
	// Stable since v1.6.
	AuthorizationDetails []map[string]any

	// Claims mirrors [ConsentScopePromptData.Claims]. A template MUST show
	// every name, for example with
	// {{range .Claims}}<li>{{.}}</li>{{end}}. Unicode direction controls are
	// replaced with U+FFFD.
	//
	// Stable since v1.6.
	Claims []string

	// Locale is the BCP 47 tag the OP resolved for this prompt.
	//
	// Stable since v1.6.
	Locale string

	// StateRef is the orchestrator's interaction state token. The
	// template MUST echo it as a hidden form field so the POST
	// round-trips through the same /oidc/interaction/{uid} path.
	StateRef string

	// CSRFToken is the per-request CSRF token. The template MUST
	// echo it as a hidden form field; the orchestrator rejects
	// submissions whose token does not match.
	CSRFToken string

	// ApprovedScopesField is the form field name the SPA submits
	// the approved scopes under. Always equal to
	// [ConsentApprovedScopesField] ("approved_scopes"); exposed as a
	// field so templates do not hard-code the literal.
	ApprovedScopesField string

	// SubmitMethod is the HTTP method the form must POST with.
	// Always "POST".
	SubmitMethod string

	// SubmitAction is the URL the form must POST to. The
	// orchestrator computes it relative to the current
	// /oidc/interaction/{uid} request.
	SubmitAction string
}

// LoginTemplateData is the data context [TemplateOverlayDriver] passes to
// LoginTemplate.Execute for every prompt except consent, chooser and
// passkey. It carries the prompt's public fields unchanged, so a template
// sees the same vocabulary a SPA reads from the JSON envelope.
//
// A template MUST:
//   - echo StateRef and CSRFToken as hidden fields named [StateRefField]
//     ("state_ref") and [CSRFTokenField] ("csrf_token"); a form that drops
//     either is refused on submission;
//   - guard every Data access with {{with .Data}} or a branch on Type: Data
//     is nil for a custom Step and for [op.WithInteractions] prompts, and
//     reading a field of a nil Data fails the render;
//   - for [PromptTypeChooseFactor], render Data.(FactorChoicePromptData)
//     .Options as radio inputs submitted under FactorField.
//
// Stable since v1.5.
type LoginTemplateData struct {
	// Type is the [Prompt.Type] being rendered, e.g. "auth.password".
	Type string

	// Data is the typed payload of a built-in step. It is nil for a custom
	// Step and for [op.WithInteractions] prompts. It is a copy for display:
	// Unicode direction controls in a username hint, a masked email address
	// and a captcha provider are replaced with U+FFFD.
	Data PromptData

	// Fields is [Prompt.Inputs]. LabelText is never empty: where the OP
	// resolved no text, it carries the Label key.
	Fields []FieldSpec

	// FactorField is the form field the factor-choice prompt submits the
	// chosen option under. Always [FactorChoiceField].
	FactorField string

	// Error is the one-shot notice of a rejected submission, or nil.
	Error *PromptError

	// Locale is the BCP 47 tag the OP resolved for this prompt.
	Locale string

	// StateRef is the continuation token; echo it as a hidden field.
	StateRef string

	// CSRFToken is the per-render CSRF token; echo it as a hidden field.
	CSRFToken string

	// SubmitMethod is the HTTP method the form must use. Always "POST".
	SubmitMethod string

	// SubmitAction is the URL the form must POST to.
	SubmitAction string
}

// ChooserAccount is a single row in the account chooser screen.
// The struct intentionally exposes only the fields a chooser UI
// can render without leaking session-internal state: the SessionID
// is opaque to the SPA and round-trips through [FormSubmission]
// verbatim, while Subject / DisplayName / AuthTime are the
// read-only labels the user picks among.
type ChooserAccount struct {
	// SessionID is the opaque identifier the SPA echoes back in
	// the submission's "session_id" field. Treat as a write-once
	// token: the orchestrator validates it belongs to the active
	// chooser group before honouring the switch.
	SessionID string `json:"session_id"`

	// Subject is the OP-internal subject identifier for this
	// account row. The SPA may render it directly (e.g.,
	// "user_017fa3...") or use it to call /userinfo for a
	// richer display. Subject and DisplayName may hold Unicode direction
	// controls; show them through [DisplayText] and submit SessionID.
	Subject string `json:"subject"`

	// DisplayName is the human-friendly label the chooser screen
	// shows. The built-in chooser resolves it from the "name" claim
	// on the matching [op/store.User] record, so it is the same label
	// the "profile" scope releases at /userinfo rather than a second
	// notion of display name.
	//
	// Empty when the user store is unwired, holds no record for the
	// subject, or carries no "name" claim. Renderers fall back to
	// Subject in that case — the shipped drivers, the chooser
	// template overlay and the SPA bundle all do.
	DisplayName string `json:"display_name"`

	// AuthTime is when the account last authenticated. SPAs
	// typically render it as a relative timestamp ("2 hours ago").
	AuthTime time.Time `json:"auth_time"`
}

// ChooserPromptData backs Prompt.Type "interaction.chooser". The
// SPA renders one row per [ChooserAccount] and POSTs back the
// chosen [ChooserAccount.SessionID] in the submission's
// "session_id" form field.
type ChooserPromptData struct {
	// Accounts is the live chooser-group membership in
	// orchestrator-defined display order (most-recently-used
	// first). An empty slice indicates no live accounts; the
	// chooser screen typically renders an "add account" CTA
	// only.
	Accounts []ChooserAccount `json:"accounts"`

	// AddAccountURL is the URL the SPA navigates to when the user
	// clicks "Add another account". Typically the same /authorize
	// request with prompt=login appended; populated by the
	// orchestrator at render time.
	AddAccountURL string `json:"add_account_url"`
}

func (ChooserPromptData) isPromptData() {}

// ChooserTemplateData is the data context [TemplateOverlayDriver]
// passes to ChooserTemplate.Execute. Templates reference fields via
// the standard [text/template] dot-notation, e.g.
// {{range .Accounts}}{{.Subject}}{{end}}.
type ChooserTemplateData struct {
	// Accounts is the live chooser-group membership in
	// orchestrator-defined display order (most-recently-used
	// first). An empty slice indicates no live accounts; the
	// template typically renders an "add account" CTA only. It is a copy
	// for display: Unicode direction controls in Subject and DisplayName
	// are replaced with U+FFFD.
	Accounts []ChooserAccount

	// AddAccountURL is the URL the template renders for the
	// "Add another account" link. Typically the same /authorize
	// request with prompt=login appended.
	AddAccountURL string

	// Locale is the BCP 47 tag the OP resolved for this prompt.
	//
	// Stable since v1.6.
	Locale string

	// StateRef is the orchestrator's interaction state token. The
	// template MUST echo it as a hidden form field.
	StateRef string

	// CSRFToken is the per-request CSRF token. The template MUST
	// echo it as a hidden form field.
	CSRFToken string

	// SessionIDField is the form field name the SPA submits the
	// chosen session under. Always equal to
	// [ChooserSessionIDField] ("session_id"); exposed as a field so
	// templates do not hard-code the literal.
	SessionIDField string

	// SubmitMethod is the HTTP method the form must POST with.
	// Always "POST".
	SubmitMethod string

	// SubmitAction is the URL the form must POST to.
	SubmitAction string
}

// FieldKind enumerates the input kinds a [FieldSpec] may declare.
// The set is intentionally small: the orchestrator validates length /
// charset / count limits per kind, and adding a new kind is a v1.x
// extension rather than an embedder concern.
//
// On the wire a FieldKind is its text name ("text", "password",
// "otp_code", "email", "hidden"); see [FieldKind.MarshalText].
type FieldKind int

// fieldKindNames maps each FieldKind to its wire spelling.
//
//nolint:gochecknoglobals // closed lookup table, read-only.
var fieldKindNames = [...]string{
	FieldText:     "text",
	FieldPassword: "password",
	FieldOTPCode:  "otp_code",
	FieldEmail:    "email",
	FieldHidden:   "hidden",
}

// MarshalText implements [encoding.TextMarshaler], rendering the kind as
// its wire name. A value outside the defined set is an error rather than
// a silently wrong spelling.
func (k FieldKind) MarshalText() ([]byte, error) {
	if k < 0 || int(k) >= len(fieldKindNames) {
		return nil, fmt.Errorf("interaction: unknown FieldKind %d", int(k))
	}
	return []byte(fieldKindNames[k]), nil
}

// UnmarshalText implements [encoding.TextUnmarshaler]. An unknown name is
// an error.
func (k *FieldKind) UnmarshalText(text []byte) error {
	for i, name := range fieldKindNames {
		if name == string(text) {
			*k = FieldKind(i)
			return nil
		}
	}
	return fmt.Errorf("interaction: unknown FieldKind %q", text)
}

// FieldKind values. The mapping to HTML <input type="..."> is the
// SPA's responsibility; the orchestrator enforces only the server-
// side constraints.
const (
	// FieldText is a free-form short text field (login hints,
	// usernames, recovery code letters).
	FieldText FieldKind = iota

	// FieldPassword is a secret-bearing field. The orchestrator
	// strips it from any audit log automatically.
	FieldPassword

	// FieldOTPCode is a numeric one-time code (TOTP, email OTP).
	FieldOTPCode

	// FieldEmail is an email address.
	FieldEmail

	// FieldHidden is a server-rendered field returned verbatim by
	// the SPA (state continuation, CSRF token).
	FieldHidden
)

// FieldSpec describes a form input the SPA should render. Validation
// constraints are declarative; the orchestrator enforces length /
// charset / count limits so the SPA cannot bypass them by handing the
// field to a custom widget.
type FieldSpec struct {
	// Name is the form key the SPA submits in [FormSubmission.Values].
	Name string `json:"name"`

	// Kind selects the server-side validation profile. See
	// [FieldKind].
	Kind FieldKind `json:"kind"`

	// Label is the i18n key the SPA resolves through its locale
	// table. The library does not interpret the value beyond echoing
	// it.
	Label string `json:"label"`

	// LabelText is Label resolved in [Prompt.Locale]. Empty when the OP
	// was built without a locale resolver; renderers then fall back on
	// Label.
	//
	// Stable since v1.5.
	LabelText string `json:"label_text,omitempty"`

	// MaxLen is the maximum byte length the orchestrator accepts
	// for this field. Zero means "use the FieldKind default".
	MaxLen int `json:"max_len"`

	// MinLen is the minimum byte length the orchestrator accepts
	// for this field. Zero means "no minimum". The bound applies only
	// to a value that was actually submitted: an optional field
	// submitted empty counts as omitted, because a browser posts every
	// rendered input whether or not the user filled it in.
	MinLen int `json:"min_len"`

	// Required marks fields the SPA must include in its submission.
	// The orchestrator rejects a submission that omits the field or
	// submits it empty. A field whose empty value is a meaningful
	// answer therefore MUST NOT be marked Required; express "the SPA
	// must send something" with MinLen instead.
	Required bool `json:"required"`

	// Pattern is an optional regex the orchestrator validates the
	// value against before passing it to [op.Authenticator.Continue].
	// Empty means "no pattern check beyond Kind validation".
	//
	// The value must match the pattern end to end, not merely contain
	// a match, so "[0-9]{6}" accepts exactly six digits and nothing
	// else; anchoring the pattern yourself is harmless. A pattern that
	// does not compile rejects every submission for the field rather
	// than passing them through unchecked.
	Pattern string `json:"pattern"`
}

// PromptTypeChooseFactor is the [Prompt.Type] of the factor-choice
// prompt, backed by [FactorChoicePromptData].
//
// Stable since v1.5.
const PromptTypeChooseFactor = "auth.choose_factor"

// Prompt types of the built-in interactions. Each is the [Prompt.Type]
// of the prompt whose data type is named alongside it.
const (
	// PromptTypePassword backs [PasswordPromptData].
	PromptTypePassword = "auth.password"
	// PromptTypeTOTP backs [TOTPPromptData].
	PromptTypeTOTP = "auth.totp"
	// PromptTypeEmailOTPSend backs [EmailOTPSendPromptData].
	PromptTypeEmailOTPSend = "auth.email_otp.send"
	// PromptTypeEmailOTPVerify backs [EmailOTPVerifyPromptData].
	PromptTypeEmailOTPVerify = "auth.email_otp.verify"
	// PromptTypePasskey backs [PasskeyPromptData].
	PromptTypePasskey = "auth.passkey" //nolint:gosec // a prompt type name, not a credential.
	// PromptTypeRecoveryCode backs [RecoveryCodePromptData].
	PromptTypeRecoveryCode = "auth.recovery_code"
	// PromptTypeConsentScope backs [ConsentScopePromptData].
	PromptTypeConsentScope = "consent.scope"
	// PromptTypeChooser backs [ChooserPromptData].
	PromptTypeChooser = "interaction.chooser"
)

// FactorChoiceField is the form field the factor-choice prompt submits
// the chosen [FactorOption.Kind] under.
//
// Stable since v1.5.
const FactorChoiceField = "factor"

// StateRefField is the hidden form field every [HTMLDriver] form carries
// the orchestrator's continuation token under, and that
// [HTMLDriver.ParseSubmission] reads back into [FormSubmission.StateRef].
const StateRefField = "state_ref"

// CSRFTokenField is the hidden form field the [HTMLDriver] emits the
// double-submit CSRF token under when the prompt carries one; the
// interaction endpoint reads it when the X-CSRF-Token header is absent.
const CSRFTokenField = "csrf_token"

// FactorChoicePromptData backs Prompt.Type [PromptTypeChooseFactor]. The
// user picks one of Options and submits its Kind under
// [FactorChoiceField].
//
// Stable since v1.5.
type FactorChoicePromptData struct {
	// Options lists the factors the user may pick, in display order.
	Options []FactorOption `json:"options"`
}

func (FactorChoicePromptData) isPromptData() {}

// FactorOption is one choice in a [FactorChoicePromptData].
//
// Stable since v1.5.
type FactorOption struct {
	// Kind is the step kind to submit under [FactorChoiceField].
	Kind string `json:"kind"`

	// Label is the i18n key "auth.factor.<kind>". Built-in kinds have
	// catalogue entries; for a kind without one (an external factor's
	// own kind) renderers show Kind itself.
	Label string `json:"label"`

	// LabelText is Label resolved in [Prompt.Locale]. Empty when the OP
	// was built without a locale resolver or the kind has no catalogue
	// entry; renderers then fall back on Label.
	//
	// Stable since v1.5.
	LabelText string `json:"label_text,omitempty"`
}

// FactorLabelKey returns the [FactorOption.Label] for kind: the
// catalogue key "auth.factor.<kind>". The built-in kinds are spelled out
// so the catalogue entries they resolve stay discoverable in source.
//
// Stable since v1.5.
func FactorLabelKey(kind string) string {
	switch kind {
	case "password":
		return "auth.factor.password"
	case "passkey":
		return "auth.factor.passkey"
	case "totp":
		return "auth.factor.totp"
	case "email_otp":
		return "auth.factor.email_otp"
	case "recovery_code":
		return "auth.factor.recovery_code"
	default:
		return "auth.factor." + kind
	}
}
