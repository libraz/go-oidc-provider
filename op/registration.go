package op

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/patterns"
)

// defaultIATUses is the consumption ceiling applied to an Initial
// Access Token when [DynamicRegistration.IATUses] is left at zero.
// Single-use is the production-grade baseline; operators who run
// invitation flows that register multiple clients from one token raise
// this explicitly.
const defaultIATUses = 1

// iatSecretBytes is the byte length of the bearer secret returned in
// [InitialAccessTokenIssued.Value]. 256 bits matches the OAuth refresh
// token entropy used elsewhere in the library and the RFC 6819 §5.1.4.2
// recommendation.
const iatSecretBytes = 32

// iatIDBytes is the byte length of the opaque identifier persisted as
// [store.InitialAccessToken.ID]. 128 bits is sufficient for a public
// identifier (collision-resistant within any realistic IAT volume) and
// short enough to stay readable in operator logs.
const iatIDBytes = 16

// DynamicRegistration configures Dynamic Client Registration (RFC 7591 /
// RFC 7592 / OpenID Connect Dynamic Client Registration 1.0). It is
// consumed by [WithDynamicRegistration] and is otherwise opaque to the
// caller.
//
// The zero value is the production-grade baseline: Initial Access
// Token required, only authorization_code + refresh_token grants, only
// the "code" response type, no metadata hook, 24 h IAT TTL, single-use
// IAT. Each field documents the override semantics individually.
type DynamicRegistration struct {
	// Open, when true, allows POST /register without an Initial Access
	// Token. Production deployments SHOULD leave this false; the OP
	// records a warn-level dcr.open_registration_used audit event on every
	// open registration so the operational impact is visible. The event
	// goes to [WithAuditLogger], else to [WithLogger]; with neither
	// configured it is discarded.
	Open bool

	// AllowedGrantTypes whitelists the grant_type values a dynamically
	// registered client may request. Empty applies the default
	// {"authorization_code", "refresh_token"}, and [New] refuses any other
	// value: service-to-service clients are statically provisioned by
	// design, because self-registration would bypass the operator review
	// the static path enforces. A grant the OP does not enable is not
	// offered even when it is listed.
	AllowedGrantTypes []string

	// AllowedResponseTypes whitelists the response_type values a
	// dynamically registered client may request. Empty applies the
	// default {"code"}. v1.0 rejects every other value at construction
	// time; the field exists so future minor releases can broaden the
	// allowlist without breaking the option signature.
	AllowedResponseTypes []string

	// ValidateMetadata, when set, is invoked on every successful
	// RFC 7591 metadata validation pass and may reject the registration
	// with a non-nil error. The returned error is surfaced to the
	// client as "invalid_client_metadata" (RFC 7591 §3.2.2).
	// Implementations SHOULD avoid leaking internal IDs or SQL into the
	// error message; the library passes the message verbatim into
	// "error_description" subject to the library's sanitisation rules.
	ValidateMetadata func(ctx context.Context, m ClientMetadata) error

	// IATTTL is the validity window of an IAT issued via
	// [Provider.IssueInitialAccessToken]. Zero applies the default
	// (24 hours). Negative values are rejected at construction time.
	IATTTL time.Duration

	// IATUses is the maximum number of registrations a single IAT
	// admits. Zero applies the default (1, single-use). Negative
	// values are rejected at construction time.
	IATUses int

	// OpenRegistrationDefaultScopes is the scope default applied to
	// open-registration POSTs ([DynamicRegistration.Open] = true) that
	// omit the scope field. The slice is space-joined into the
	// response and persisted on the [store.Client.Scopes] record so
	// the registered client can request those scopes at /authorize.
	//
	// The zero value is an empty slice — open registrations that omit
	// scope are persisted with no scopes, and any subsequent
	// /authorize request that spells out scopes the client did not
	// register for is rejected as invalid_scope. Embedders that need
	// a wider default — for example, "fall through to all public
	// scopes" — set this explicitly to {"openid"} or the discovery
	// scope list. The IAT-bound path is unchanged: when an IAT is
	// presented, [store.InitialAccessToken.AllowedScopes] still wins
	// over this option.
	//
	// Each entry MUST be a registered scope at [New] time;
	// unrecognised values are rejected as a configuration error.
	OpenRegistrationDefaultScopes []string

	// OnClientDeleted is the optional cascade hook invoked after a
	// successful DELETE /register/{client_id} (RFC 7592 §2.3). The
	// library removes the client, its registration access token and its
	// Shared Signals stream, and revokes its grants, refresh tokens and
	// access tokens in every substore that implements
	// [store.RevokeByClient]. This hook is for the substores that do not,
	// which [New] names in a startup log line, and for the embedder's own
	// records of the client.
	//
	// The hook runs in the request goroutine after the deletes
	// complete and before the 204 is written. A non-nil error is
	// logged through the configured slog handler but does not change
	// the response — the client record is already gone, and
	// surfacing the error to the RP would imply a recoverable
	// failure that the embedder cannot retry. Implementations MUST
	// be safe for concurrent use; the registration handler is
	// invoked from every request goroutine.
	OnClientDeleted func(ctx context.Context, clientID string) error

	// OnClientDeletedSnapshot is an optional custom-store delete-cascade hook.
	// When the configured grant store implements [store.GrantSubjectLister],
	// the registration handler snapshots the target client and a bounded list
	// of its granted subjects before deleting the client, then invokes this
	// hook with that snapshot (alongside the built-in direct back-channel
	// coordinator when one is wired). It is intended for custom fan-out that
	// cannot look the client up after deletion. A nil hook leaves only the
	// built-in path and [OnClientDeleted] compatibility hook. Errors are logged
	// and do not change the successful DELETE response, matching
	// [OnClientDeleted].
	OnClientDeletedSnapshot func(ctx context.Context, client *store.Client, subjects []string) error
}

// ClientMetadata is the OpenID Connect Dynamic Client Registration 1.0
// §2 view of a client passed to [DynamicRegistration.ValidateMetadata].
// Field semantics follow the spec; metadata fields the spec does not
// name are not visible at this hook so embedders cannot accidentally
// gate registration on internal-only attributes.
//
// Slice fields are owned by the library and MUST NOT be mutated by the
// hook; the library does not defensively copy on the way in.
type ClientMetadata struct {
	// RedirectURIs is the candidate redirect_uri set the RP submitted.
	// The library has already enforced the RFC 8252 native-app rules
	// by the time the hook runs (loopback URIs restricted to
	// 127.0.0.1 / [::1] with a wildcard port, custom schemes required
	// to be reverse-DNS, exact match otherwise) and, under a FAPI profile,
	// refused http outside a loopback address; embedders MAY tighten
	// further.
	RedirectURIs []string

	// GrantTypes is the candidate grant_types list. The library has
	// already checked this against
	// [DynamicRegistration.AllowedGrantTypes] and dropped refresh_token at
	// an OP without that grant; embedders MAY apply
	// further per-tenant restrictions.
	GrantTypes []string

	// ResponseTypes is the candidate response_types list, filtered
	// through [DynamicRegistration.AllowedResponseTypes].
	ResponseTypes []string

	// Scope is the requested scope value as a single
	// space-separated string per OIDC Core 1.0 §5.4.
	Scope string

	// TokenEndpointAuthMethod is the candidate authentication method
	// at the token endpoint (e.g. "client_secret_basic",
	// "private_key_jwt", "none").
	TokenEndpointAuthMethod string

	// TokenEndpointAuthSigningAlg restricts private_key_jwt
	// client_assertion signatures to this JWS alg when non-empty. It is
	// empty for a client of any other authentication method.
	TokenEndpointAuthSigningAlg string

	// TLSClientAuthSubjectDN, TLSClientAuthSANDNS, TLSClientAuthSANURI,
	// TLSClientAuthSANIP and TLSClientAuthSANEmail are the RFC 8705 §2.1.2
	// tls_client_auth_* matchers (subject DN, then the dNSName, URI,
	// iPAddress and rfc822Name SANs). A tls_client_auth registration
	// carries exactly one; every other token_endpoint_auth_method leaves
	// all five empty. The library has already enforced that rule by the
	// time the hook runs.
	TLSClientAuthSubjectDN string
	TLSClientAuthSANDNS    string
	TLSClientAuthSANURI    string
	TLSClientAuthSANIP     string
	TLSClientAuthSANEmail  string

	// ApplicationType is "web" (the default when omitted) or "native".
	// Custom-scheme redirect URIs require "native"; loopback http
	// redirect URIs admit the IP literals for either type and the
	// textual "localhost" only under [WithAllowLocalhostRedirectURIs].
	// Under a FAPI profile only a "native" client may use http at all.
	ApplicationType string

	// SubjectType is "public" or "pairwise". v1.0 only accepts
	// "pairwise" when WithPairwiseSubject is configured.
	SubjectType string

	// IDTokenSignedResponseAlg is the requested ID token alg. The
	// algorithm [WithSigningAlgorithm] selects is the only accepted
	// value and fills it in when omitted; any other algorithm is
	// rejected with invalid_client_metadata. See [SigningKey] for why
	// the OP signs with a single algorithm.
	IDTokenSignedResponseAlg string

	// SectorIdentifierURI is the OIDC Dynamic Client Registration 1.0
	// §2 sector identifier URL used to compute pairwise subjects.
	SectorIdentifierURI string

	// ClientName is the human-readable client name (RFC 7591 §2).
	ClientName string

	// ClientURI is the homepage URL of the client.
	ClientURI string

	// LogoURI is the URL of the client's logo.
	LogoURI string

	// PolicyURI is the URL of the client's privacy policy.
	PolicyURI string

	// TosURI is the URL of the client's terms of service.
	TosURI string

	// JWKsURI is the URL of the client's JSON Web Key Set.
	JWKsURI string

	// JWKs is the inline JSON Web Key Set, if the client supplied one
	// in lieu of jwks_uri.
	JWKs json.RawMessage

	// Contacts is the list of contact email addresses for the client.
	Contacts []string

	// DefaultMaxAge is the default max_age (seconds) the client wants
	// applied to authorize requests. Nil means the metadata was absent.
	DefaultMaxAge *int64

	// RequireAuthTime is true when the client requires the
	// "auth_time" claim in issued ID tokens.
	RequireAuthTime bool

	// DefaultACRValues lists the default acr_values for authorize
	// requests.
	DefaultACRValues []string

	// InitiateLoginURI is the URL the OP can use to initiate login at
	// the client per OIDC Core 1.0 §4.
	InitiateLoginURI string

	// RequestURIs lists the request_uri values the client pre-registers
	// for JAR (RFC 9101). Registration refuses the member at an OP that
	// accepts no request_uri.
	RequestURIs []string

	// RequestObjectSigningAlg is the JWS "alg" the client commits to
	// using when it signs authorization request objects (RFC 9101 §4 /
	// OIDC Dynamic Client Registration 1.0 §2). Empty leaves the choice
	// to the OP's allow-list. This and the two encryption members below are
	// left empty at an OP where no endpoint takes request objects.
	RequestObjectSigningAlg string

	// RequestObjectEncryptionAlg, when non-empty, signals that the
	// client encrypts its authorization request objects with the
	// named JWE `alg` (OIDC Dynamic Client Registration 1.0 §2).
	// Registration refuses a value the OP holds no [WithEncryptionKeyset]
	// key for, so an OP without that option refuses every value. The
	// registered value does not pin the client: the JAR verifier accepts
	// any alg on the OP allow-list (see [SupportedEncryptionAlgs]) that a
	// configured key can decrypt.
	//
	// Stable since v1.0.
	RequestObjectEncryptionAlg string

	// RequestObjectEncryptionEnc mirrors [RequestObjectEncryptionAlg]
	// for the JWE content-encryption (`enc`) advertisement. Allowed
	// values are listed by [SupportedEncryptionEncs].
	//
	// Stable since v1.0.
	RequestObjectEncryptionEnc string

	// IDTokenEncryptedResponseAlg, when non-empty, signals that the
	// client wants the OP to encrypt issued ID tokens with the named
	// JWE `alg` (OIDC Core 1.0 §10.2 / OIDC Dynamic Client
	// Registration 1.0 §2). The value must be on the OP allow-list
	// (see [SupportedEncryptionAlgs]) and, per DCR validation, must be
	// paired with a non-empty [IDTokenEncryptedResponseEnc]. Every
	// id_token the OP issues to the client — from the
	// authorization_code, refresh_token, device_code, and CIBA grants,
	// and from a custom grant that signs its own id_token — is then
	// encrypted before it reaches the wire.
	//
	// Stable since v1.0.
	IDTokenEncryptedResponseAlg string

	// IDTokenEncryptedResponseEnc mirrors [IDTokenEncryptedResponseAlg]
	// for the JWE content-encryption (`enc`) advertisement. Allowed
	// values are listed by [SupportedEncryptionEncs]; DCR rejects a
	// registration that sets one of the pair without the other.
	//
	// Stable since v1.0.
	IDTokenEncryptedResponseEnc string

	// UserInfoEncryptedResponseAlg, when non-empty, signals that the
	// client wants the OP to encrypt /userinfo responses with the
	// named JWE `alg` (OIDC Core 1.0 §5.3 / OIDC Dynamic Client
	// Registration 1.0 §2). The value must be on the OP allow-list
	// (see [SupportedEncryptionAlgs]).
	//
	// Stable since v1.0.
	UserInfoEncryptedResponseAlg string

	// UserInfoEncryptedResponseEnc mirrors
	// [UserInfoEncryptedResponseAlg] for the JWE content-encryption
	// (`enc`) advertisement. Allowed values are listed by
	// [SupportedEncryptionEncs].
	//
	// Stable since v1.0.
	UserInfoEncryptedResponseEnc string

	// AuthorizationEncryptedResponseAlg, when non-empty, signals that
	// the client wants the OP to encrypt JARM authorization responses
	// with the named JWE `alg` (JARM / OIDC Dynamic Client
	// Registration 1.0 §2). The value must be on the OP allow-list
	// (see [SupportedEncryptionAlgs]), and [feature.JARM] must be enabled.
	//
	// Stable since v1.0.
	AuthorizationEncryptedResponseAlg string

	// AuthorizationEncryptedResponseEnc mirrors
	// [AuthorizationEncryptedResponseAlg] for the JWE
	// content-encryption (`enc`) advertisement. Allowed values are
	// listed by [SupportedEncryptionEncs].
	//
	// Stable since v1.0.
	AuthorizationEncryptedResponseEnc string

	// IntrospectionEncryptedResponseAlg, when non-empty, signals that
	// the client wants the OP to encrypt JWT introspection responses
	// with the named JWE `alg` (RFC 7662 + draft JWT Response for
	// OAuth Token Introspection / OIDC Dynamic Client Registration
	// 1.0 §2). The value must be on the OP allow-list (see
	// [SupportedEncryptionAlgs]), and [feature.Introspect] must be enabled.
	//
	// Stable since v1.0.
	IntrospectionEncryptedResponseAlg string

	// IntrospectionEncryptedResponseEnc mirrors
	// [IntrospectionEncryptedResponseAlg] for the JWE
	// content-encryption (`enc`) advertisement. Allowed values are
	// listed by [SupportedEncryptionEncs].
	//
	// Stable since v1.0.
	IntrospectionEncryptedResponseEnc string

	// IntrospectionSignedResponseAlg selects the JWS algorithm for a JWT
	// introspection response. Empty and "none" are normalized to the JSON
	// response mode; the algorithm [WithSigningAlgorithm] selects is the
	// only signed value accepted, and selects the JWT response mode. A
	// signed value needs [feature.Introspect].
	IntrospectionSignedResponseAlg string

	// UserInfoSignedResponseAlg, when non-empty, selects a signed JWT
	// UserInfo response for every request, whatever its Accept header says.
	// "none" is normalized to empty, which leaves the shape to the Accept
	// header, or to UserInfo encryption when that is registered; "none"
	// beside UserInfo encryption is refused. The algorithm
	// [WithSigningAlgorithm] selects is the only signed value accepted.
	//
	// Stable since v1.6.
	UserInfoSignedResponseAlg string

	// PostLogoutRedirectURIs lists the candidate URIs the client wants
	// to register for OpenID Connect RP-Initiated Logout 1.0 §3
	// post_logout_redirect_uri matching. The library has already
	// enforced the scheme/host shape (https, loopback http, or a
	// reverse-DNS custom scheme for native clients) by the time the
	// hook runs; embedders MAY tighten further (e.g. host allow-list
	// per tenant). An empty slice means the client cannot use
	// post_logout_redirect_uri at /end_session at all.
	PostLogoutRedirectURIs []string

	// BackchannelLogoutURI is the absolute https:// URL the OP POSTs
	// a logout_token to when an OIDC Back-Channel Logout 1.0 §2 event
	// fires for the registered client. Empty means the client did not
	// register for back-channel logout delivery.
	//
	// Stable since v1.0.
	BackchannelLogoutURI string

	// BackchannelLogoutSessionRequired requests a "sid" claim on the
	// logout_token (OIDC Back-Channel Logout 1.0 §2.5). The library
	// currently rejects true because it cannot recover an RP-specific
	// session lineage. Back-channel delivery remains available through
	// [ClientMetadata.BackchannelLogoutURI] with sub-only tokens.
	//
	// Stable since v1.0.
	BackchannelLogoutSessionRequired bool
}

// InitialAccessTokenSpec configures the IAT issued by
// [Provider.IssueInitialAccessToken]. Zero TTL applies the default from
// [DynamicRegistration.IATTTL]; zero MaxUses applies
// [DynamicRegistration.IATUses]. Negative values for either field are
// rejected.
type InitialAccessTokenSpec struct {
	// TTL is the validity window of the issued IAT. Zero falls back
	// to [DynamicRegistration.IATTTL].
	TTL time.Duration

	// MaxUses is the consumption ceiling. Zero falls back to
	// [DynamicRegistration.IATUses].
	MaxUses int

	// AllowedScopes constrains the scope values a client registered
	// via this IAT may request. Empty means the OP applies its global
	// scope policy without an extra IAT-level filter. An entry that is
	// not a scope-token of RFC 6749 §3.3 is rejected.
	AllowedScopes []string

	// Tag is an opaque operator-supplied identifier surfaced in audit
	// logs (e.g. "tenant-acme-2026-04"). The library writes it into
	// the IAT record verbatim and never interprets the value. A tag over
	// 255 characters, with a NUL byte or with invalid UTF-8 is rejected.
	Tag string
}

// InitialAccessTokenIssued is the result of
// [Provider.IssueInitialAccessToken]. Value is the bearer secret to
// hand to the operator; the OP retains only the SHA-256 hash. Callers
// MUST treat Value as a credential — log only ID and ExpiresAt, never
// Value. There is no second copy: the library does NOT emit Value via
// audit events, slog hooks, or any sink besides this struct, and a
// rotation flow that loses Value MUST mint a fresh IAT rather than
// attempt recovery.
//
// Recommended handling:
//
//   - Pass Value directly to the operator's secret manager (Vault,
//     AWS Secrets Manager, sealed-secret) before any error path can
//     run, so a panic / network error after the IAT row is committed
//     does not leave the secret stranded only in the calling
//     goroutine's memory.
//   - When delivering Value out of band (invitation email, RP intake
//     form), do so with the same care a one-time refresh-token rotation
//     gets: TLS-only transport, recipient identification, and the
//     understanding that the IAT itself bootstraps a confidential
//     client credential.
//   - In demos and examples Value MAY be printed to stdout for
//     observability, but the example MUST be labelled "demo only" and
//     production code MUST NOT log Value.
type InitialAccessTokenIssued struct {
	// ID is the opaque public identifier for the IAT, suitable for
	// audit logs and for [Provider.RevokeInitialAccessToken]. It is
	// not a secret.
	ID string

	// Value is the bearer secret presented at /register. It is
	// returned exactly once; the library cannot recover it after the
	// call returns. See the type-level godoc for handling guidance —
	// Value MUST NOT be logged, persisted to disk, or echoed through
	// audit emitters in production code.
	Value string

	// ExpiresAt is the wall-clock time at which the IAT becomes
	// invalid regardless of remaining uses.
	ExpiresAt time.Time
}

// WithDynamicRegistration enables RFC 7591 / RFC 7592 / OpenID Connect
// Dynamic Client Registration 1.0 on the [Provider]. The option mounts
// the /register endpoint, advertises "registration_endpoint" in the
// discovery document when the authorization_code grant is enabled, and
// unlocks [Provider.IssueInitialAccessToken] /
// [Provider.RevokeInitialAccessToken].
//
// Calling the option twice fails at construction time so the operator
// notices the duplicate. The supplied [DynamicRegistration] is
// validated eagerly: negative TTL or MaxUses, unknown grant types, and
// response types other than "code" are rejected. Defaults documented
// on each [DynamicRegistration] field are applied at [New] time after
// every option has run.
//
// The configured [store.Store] MUST expose non-nil
// [store.InitialAccessTokenStore] and [store.RegistrationAccessTokenStore]
// substores; backends without those (a Redis-only deployment, for
// example) are rejected by [New] with a clear error rather than
// failing the first POST /register.
//
// Registered clients may hold only the authorization_code and refresh_token
// grants; seed the clients of other grants with [WithStaticClients]. An OP
// without authorization_code registers no new client; the option stays
// valid, so that clients registered earlier can still be read, updated and
// deleted.
//
// Stable since v1.0.
func WithDynamicRegistration(o DynamicRegistration) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithDynamicRegistration"); err != nil {
			return err
		}
		if err := validateDynamicRegistration(o); err != nil {
			return err
		}
		// Defensive copy of slice fields so a later mutation of the
		// caller's slice does not silently change the OP's policy.
		copyCfg := o
		copyCfg.AllowedGrantTypes = slices.Clone(o.AllowedGrantTypes)
		copyCfg.AllowedResponseTypes = slices.Clone(o.AllowedResponseTypes)
		copyCfg.OpenRegistrationDefaultScopes = slices.Clone(o.OpenRegistrationDefaultScopes)
		c.dcr = &copyCfg
		return nil
	})
}

// validateDynamicRegistration enforces the [WithDynamicRegistration]
// invariants that can be checked without consulting the rest of the
// configuration. Cross-cutting checks (store substore presence)
// live in [config.validateRegistration].
func validateDynamicRegistration(o DynamicRegistration) error {
	if o.IATTTL < 0 {
		return newConfigurationError("WithDynamicRegistration: IATTTL must not be negative", nil)
	}
	if o.IATUses < 0 {
		return newConfigurationError("WithDynamicRegistration: IATUses must not be negative", nil)
	}
	for _, gt := range o.AllowedGrantTypes {
		if !registrationGrantAllowed(gt) {
			return newConfigurationError("WithDynamicRegistration: AllowedGrantTypes contains unsupported value "+gt, nil)
		}
	}
	for _, rt := range o.AllowedResponseTypes {
		if rt != "code" {
			return newConfigurationError("WithDynamicRegistration: AllowedResponseTypes only accepts \"code\" in v1.0", nil)
		}
	}
	return nil
}

// registrationGrantAllowed reports whether wire is one of the
// grant.Type wire values the library is willing to expose to dynamic
// registration. The check is wire-form rather than enum-form so
// embedders can pass the same strings they already use in static
// client metadata.
func registrationGrantAllowed(wire string) bool {
	switch wire {
	case grant.AuthorizationCode.String(), grant.RefreshToken.String():
		return true
	default:
		return false
	}
}

// defaultRegistrationGrantTypes returns the wire-form grant_types a
// dynamically registered client may request when
// [DynamicRegistration.AllowedGrantTypes] is left empty. The list is
// returned afresh on every call so callers may freely mutate it.
func defaultRegistrationGrantTypes() []string {
	return []string{
		grant.AuthorizationCode.String(),
		grant.RefreshToken.String(),
	}
}

// defaultRegistrationResponseTypes returns the wire-form response_types
// a dynamically registered client may request when
// [DynamicRegistration.AllowedResponseTypes] is left empty. v1.0 ships
// with "code" only.
func defaultRegistrationResponseTypes() []string {
	return []string{"code"}
}

// IssueInitialAccessToken creates and persists a new Initial Access
// Token. Operators call this from Go code (cron, invitation flow,
// tenant provisioning); the library deliberately does not expose an
// admin REST endpoint for IAT issuance because authentication of the
// caller is the embedder's responsibility.
//
// The returned [InitialAccessTokenIssued.Value] is the bearer secret
// the registering RP MUST present in its POST /register
// "Authorization: Bearer …" header. The library hashes Value with
// SHA-256 before writing the row, so this call is the ONLY chance to
// read the secret — neither [Provider.RevokeInitialAccessToken] nor
// any audit emitter can recover it after the function returns. A
// caller that loses the value MUST mint a fresh IAT and revoke the
// stranded one.
//
// Treat Value with the care due any single-use credential:
//
//   - Do NOT log it. Issuing and revoking an IAT emit no audit event,
//     and the library never writes Value to one; calling code MUST
//     uphold the same invariant.
//   - Pass it directly to the operator's secret manager or to the
//     out-of-band channel that delivers it to the operator (invitation
//     email, RP intake form). Hand-off SHOULD happen before any
//     subsequent error path can run.
//   - In demos and examples Value MAY be printed to stdout, but the
//     example MUST be labelled "demo only" and the same code MUST NOT
//     ship to production.
//
// Returns [ErrDynamicRegistrationDisabled] when [WithDynamicRegistration]
// was not configured. Every other failure is an [*Error] callers can
// branch on with [errors.As], and the code separates the two kinds: a
// rejected argument (a negative TTL or MaxUses, a Tag no shipped store
// can hold, an AllowedScopes entry that is no scope-token) carries
// configuration_error, while a failure of the underlying store or of
// credential generation carries server_error. The split matters because
// only the first is worth retrying with different input.
func (p *Provider) IssueInitialAccessToken(ctx context.Context, spec InitialAccessTokenSpec) (*InitialAccessTokenIssued, error) {
	if p.cfg.dcr == nil {
		return nil, ErrDynamicRegistrationDisabled
	}
	if spec.TTL < 0 {
		return nil, newConfigurationError("IssueInitialAccessToken: TTL must not be negative", nil)
	}
	if spec.MaxUses < 0 {
		return nil, newConfigurationError("IssueInitialAccessToken: MaxUses must not be negative", nil)
	}
	if !identifier.Storable(spec.Tag) {
		return nil, newConfigurationError("IssueInitialAccessToken: Tag must be at most "+strconv.Itoa(identifier.MaxLen)+
			" characters of valid UTF-8 without a NUL byte", nil)
	}
	for i, scope := range spec.AllowedScopes {
		if !oidcscope.IsToken(scope) {
			return nil, newConfigurationError("IssueInitialAccessToken: AllowedScopes["+strconv.Itoa(i)+
				"] must be "+oidcscope.TokenRule, nil)
		}
	}
	ttl := spec.TTL
	if ttl == 0 {
		ttl = p.cfg.dcr.IATTTL
	}
	maxUses := spec.MaxUses
	if maxUses == 0 {
		maxUses = p.cfg.dcr.IATUses
	}
	id, err := keys.RandomBase64URL(iatIDBytes)
	if err != nil {
		return nil, &Error{
			Code:        codeServerError,
			Description: "IssueInitialAccessToken: random ID generation failed",
			Cause:       err,
		}
	}
	secret, err := keys.RandomBase64URL(iatSecretBytes)
	if err != nil {
		return nil, &Error{
			Code:        codeServerError,
			Description: "IssueInitialAccessToken: random secret generation failed",
			Cause:       err,
		}
	}
	now := p.cfg.clock.Now().UTC()
	rec := &store.InitialAccessToken{
		ID:            id,
		HashedValue:   patterns.Digest(secret),
		MaxUses:       maxUses,
		Uses:          0,
		AllowedScopes: slices.Clone(spec.AllowedScopes),
		Tag:           spec.Tag,
		ExpiresAt:     now.Add(ttl),
		CreatedAt:     now,
	}
	if err := p.cfg.substores().InitialAccessTokens().Put(ctx, rec); err != nil {
		return nil, &Error{
			Code:        codeServerError,
			Description: "IssueInitialAccessToken: store rejected Put",
			Cause:       err,
		}
	}
	return &InitialAccessTokenIssued{
		ID:        id,
		Value:     secret,
		ExpiresAt: rec.ExpiresAt,
	}, nil
}

// RevokeInitialAccessToken deletes the IAT identified by id. The
// operation is idempotent: a missing token is reported as success
// (nil) rather than [store.ErrNotFound] because the post-condition
// the caller cares about — "the token does not exist" — is satisfied
// either way. Treating "already gone" as an error would force every
// embedder to wrap the call in [errors.Is] just to defend against
// the harmless race where two operators revoke concurrently or the
// IAT expired between lookup and revoke; we do that filtering once
// here so the surface stays clean.
//
// All other store errors are wrapped in a server_error [*Error] so
// callers can branch on [errors.As]; an empty id is the one
// configuration_error, rejected up front so a caller who lost track of
// the value cannot silently no-op a "delete every token" request.
//
// Returns [ErrDynamicRegistrationDisabled] when [WithDynamicRegistration]
// was not configured.
func (p *Provider) RevokeInitialAccessToken(ctx context.Context, id string) error {
	if p.cfg.dcr == nil {
		return ErrDynamicRegistrationDisabled
	}
	if id == "" {
		return newConfigurationError("RevokeInitialAccessToken: id must not be empty", nil)
	}
	if err := p.cfg.substores().InitialAccessTokens().Delete(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Idempotent: the token is already absent, so the
			// caller's post-condition holds. Surfacing the error
			// would force every embedder to swallow it manually.
			return nil
		}
		return &Error{
			Code:        codeServerError,
			Description: "RevokeInitialAccessToken: store rejected Delete",
			Cause:       err,
		}
	}
	return nil
}
