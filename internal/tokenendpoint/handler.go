package tokenendpoint

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/libraz/go-oidc-provider/internal/assertiongrant"
	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/clientencjwks"
	"github.com/libraz/go-oidc-provider/internal/customgrant"
	"github.com/libraz/go-oidc-provider/internal/dpop"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/mtls"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Audit event names sourced from the typed registry that backs the public
// op/audit.Event catalog.
const (
	auditTokenIssued                         = string(auditevent.AuditTokenIssued)
	auditTokenRefreshed                      = string(auditevent.AuditTokenRefreshed)
	auditRefreshPriorAccessTokenRevokeFailed = string(auditevent.AuditRefreshPriorAccessTokenRevokeFailed)
	auditTokenRevoked                        = string(auditevent.AuditTokenRevoked)
	auditTokenRevokeFailed                   = string(auditevent.AuditTokenRevokeFailed)
	auditRefreshGrantRevokeFailed            = string(auditevent.AuditRefreshGrantRevokeFailed)
	auditCodeConsumed                        = string(auditevent.AuditCodeConsumed)
	auditCodeReplayDetected                  = string(auditevent.AuditCodeReplayDetected)
	auditRedirectURIMismatch                 = string(auditevent.AuditRedirectURIMismatch)
	auditPKCEViolation                       = string(auditevent.AuditPKCEViolation)
	failureStagePriorAccessTokenRevoke       = "prior_access_token_revoke"
)

// ttlBucketDefault / ttlBucketOffline name the two refresh-token TTL
// buckets the issuer chooses between. The value rides on audit
// extras so SOC tooling can distinguish a long-lived offline_access
// chain from the conventional rotation cadence without re-reading
// the granted scope set.
const (
	ttlBucketDefault = "default"
	ttlBucketOffline = "offline"
)

// defaultIDTokenTTL is the lifetime of every issued id_token. The OP
// exposes no option to change it.
const defaultIDTokenTTL = 10 * time.Minute

// The wire grant_type values the built-in handlers implement. They are
// named constants because three separate gates key on them — dispatch,
// the Provider-level enabled-grant set, and the per-client
// [store.Client.GrantTypes] check — and a literal that drifts in one of
// them fails open rather than loudly.
const (
	grantTypeAuthorizationCode = "authorization_code"
	grantTypeRefreshToken      = "refresh_token"
	grantTypeClientCredentials = "client_credentials"
	grantTypeDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
	grantTypeCIBA              = "urn:openid:params:grant-type:ciba"
	grantTypeJWTBearer         = "urn:ietf:params:oauth:grant-type:jwt-bearer" //nolint:gosec // G101: grant type URN, not a credential.
)

// grantEnabled reports whether the Provider accepts grantType. A nil
// [Deps.EnabledGrants] disables the gate; see the field's godoc.
func (d *Deps) grantEnabled(grantType string) bool {
	if d.EnabledGrants == nil {
		return true
	}
	return slices.Contains(d.EnabledGrants, grantType)
}

// tokenSingleValuedParams is the closed list of /token form parameters
// RFC 6749 §3.2 forbids from appearing more than once. The list spans
// every grant the dispatcher routes (authorization_code, refresh_token,
// device_code, ciba, client_credentials, jwt-bearer) plus the credentials the
// shared [clientauth] parser consumes; running the duplicate check
// before grant dispatch closes the wire-shape gap independent of which
// grant the request claims.
//
// "resource" is intentionally absent — RFC 8707 §2 allows the resource
// indicator to repeat, and the client_credentials path reads it as a
// slice rather than through Get — and any unknown form key is silently
// tolerated so a future profile that adds a multi-valued parameter does
// not have to plumb through a separate allow-list. The custom-grant
// dispatcher hands the whole form to an embedder-supplied handler, so
// parameters private to such a grant are outside this contract too.
//
// The list must stay in step with what the package actually reads:
// every parameter consumed through PostForm.Get is single-valued by
// construction, and one that is missing here resolves silently to one
// occurrence instead of being rejected. A source-level guard in the
// package tests derives the read set mechanically and fails on drift.
//
//nolint:gochecknoglobals // closed allow-list, intentional package state.
var tokenSingleValuedParams = []string{
	"grant_type",
	"client_id",
	"client_secret",
	"client_assertion_type",
	"client_assertion",
	"code",
	"redirect_uri",
	"code_verifier",
	"refresh_token",
	"scope",
	"device_code",
	"auth_req_id",
	"authorization_details",
	"assertion",
}

// Clock is the package-local view of the wall clock. It mirrors the
// userinfo handler's posture: a structurally-typed interface so a value
// satisfying [github.com/libraz/go-oidc-provider/op.Clock] flows through
// without an explicit adapter, and a nil falls back to the system clock.
type Clock = timex.Clock

// Deps bundles the runtime dependencies the token endpoint needs. The
// HTTP layer constructs a [Deps] once at startup and passes it to
// [Handler]; the handler is otherwise self-contained.
type Deps struct {
	// Issuer is the OP issuer URL. It is written into the "iss" claim of
	// every issued JWT and MUST match the value advertised in discovery.
	Issuer string

	// Clients is the read-only client registry. The handler looks the
	// authenticated client_id up here before delegating to [authn].
	Clients store.ClientStore

	// Codes is the substore for authorization codes. The handler wires
	// it into an [authcode.Exchanger] on every request.
	Codes store.AuthorizationCodeStore

	// RefreshTokens is the substore for refresh tokens. The handler
	// wires it into both a [refresh.Exchanger] and a [refresh.Issuer].
	RefreshTokens store.RefreshTokenStore

	// Transactions, when supplied, lets the refresh handler stage Consume,
	// credential persistence, and the durable retry response before emitting an
	// HTTP success. The op router wires a Store that implements it; direct
	// embedders may leave it nil and retain the individual-store contract.
	Transactions store.Transactional

	// Grants is the consent substore. Used for "auth_time" lookups when
	// minting the id_token.
	Grants store.GrantStore

	// UserStore is the read-only end-user lookup the handler consults
	// before every authorization_code, refresh_token, device_code and
	// CIBA redemption — a subject it no longer holds earns invalid_grant
	// and a grant teardown (a jwt-bearer redemption earns access_denied,
	// having no grant to tear down) — and when projecting the OIDC Core 1.0 §5.5
	// "claims" request payload onto the id_token. A nil value disables
	// both: the redemption proceeds and the id_token carries only the
	// standard claims plus the per-grant ACR/AMR/auth_time.
	UserStore store.UserStore

	// SubjectProjector, when non-nil, converts the OP-internal raw
	// subject into the per-client public OIDC "sub" value. The
	// projection is applied at every wire egress so RFC 9068 §3 holds
	// (the JWT access token "sub" matches the id_token "sub") and
	// OIDC Core §8.1 / §5.4 hold (userinfo and id_token surface the
	// same pairwise value to the client):
	//
	//   - id_token "sub": projected on issuance.
	//   - JWT access token "sub" (RFC 9068): projected at mintAccessToken;
	//     the JTI revocation registry shadow row keeps the raw value so
	//     OP-internal revocation lookups remain stable.
	//   - Opaque access-token store row: keeps the raw subject; the
	//     introspection handler re-projects on egress.
	//   - Refresh-token store row: keeps the raw subject; the
	//     introspection handler re-projects on egress.
	//   - Grant and authorization-code records: keep the raw subject so
	//     prompt=none / silent-renew lookups by (subject, client_id)
	//     succeed against the session's user-scoped identifier.
	//
	// The userinfo handler recovers the raw subject by pivoting through
	// the access token's "gid" private claim to the owning grant; that
	// path is the only place the OP needs to invert the projection, and
	// because the projection itself is not invertible (HMAC-style salted
	// generators are the common case) the pivot is the load-bearing
	// recovery mechanism rather than a convenience.
	//
	// client_credentials and custom-grant flows skip projection because
	// the "sub" they carry is the client identifier (or a handler-chosen
	// string), not an end-user subject the pairwise generator is
	// configured for.
	SubjectProjector func(ctx context.Context, raw string, client *store.Client) (string, error)

	// Keys is the active OP keyset. The first entry signs newly-issued
	// JWTs; retiring entries are advertised in JWKS only.
	Keys *keys.Set

	// Clock supplies the current wall-clock reading. A nil Clock falls
	// back to [timex.SystemClock].
	Clock Clock

	// AccessTokenTTL is the lifetime of issued access tokens. Zero or
	// negative falls back to [timex.AccessTokenTTLDefault].
	AccessTokenTTL time.Duration

	// RefreshTokenTTL is the lifetime of issued refresh tokens. Zero or
	// negative falls back to [timex.RefreshTokenTTLDefault].
	RefreshTokenTTL time.Duration

	// RefreshTokenOfflineTTL is the lifetime applied to refresh tokens
	// issued under the OIDC Core 1.0 §11 "offline_access" scope. Zero
	// defers to [RefreshTokenTTL] so embedders that do not distinguish
	// offline use never see the second knob. The handler picks the
	// offline TTL whenever the granted scope contains "offline_access".
	RefreshTokenOfflineTTL time.Duration

	// RefreshTokenGraceTTL bounds the RFC 9700 §2.2.2 grace window
	// during which a just-rotated refresh token is still accepted. The
	// token endpoint forwards this verbatim to
	// [refresh.ExchangerConfig.GraceTTL], whose three sentinels apply:
	// zero falls back to [refresh.GraceTTLDefault] (currently 60s),
	// positive values are used as the explicit window, and negative
	// values disable the window entirely so any re-presentation of a
	// consumed token is treated as a replay.
	RefreshTokenGraceTTL time.Duration

	// RefreshTokenRotationDisabled makes the refresh_token grant leave
	// the presented refresh token in place: the response carries no
	// refresh_token, and the presented one stays redeemable until it
	// expires or is revoked. RefreshTokenGraceTTL is then unused. The op
	// layer sets it under the profiles FAPI 2.0 Security Profile
	// §5.3.2.1 binds.
	RefreshTokenRotationDisabled bool

	// RefreshRetryEncryptionKeys contains the active and retiring 32-byte
	// cookie-key materials used (after domain separation) to encrypt durable
	// refresh response-loss caches. The op router wires its cookie-key ring
	// here; direct handler embedders enabling grace recovery must do likewise.
	RefreshRetryEncryptionKeys [][]byte

	// StrictOfflineAccess flips the refresh-token issuance gate to the
	// strict reading of OIDC Core 1.0 §11. When true, refresh tokens
	// are issued (on authcode exchange) and accepted (on refresh
	// rotation) only when the granted scope contains "offline_access";
	// the gate runs in addition to the existing "openid" + per-client
	// `refresh_token` grant requirement.
	StrictOfflineAccess bool

	// OpenIDScopeOptional mirrors
	// [authorize.Policy.OpenIDScopeOptional], which the authorization
	// endpoints apply to the request that produced the grant being
	// exchanged here: the deployment serves
	// plain OAuth 2.0 clients alongside OIDC ones, so a granted scope
	// without "openid" is legitimate. The flag lifts the "openid"
	// precondition from the refresh-token issuance gate, which otherwise
	// would silently withhold refresh tokens from exactly the non-OIDC
	// grants the option exists to serve. The per-client `refresh_token`
	// grant registration still applies. Wired by the OP from
	// [op.WithOpenIDScopeOptional]; mutually exclusive with
	// StrictOfflineAccess, which op.New rejects at construction.
	OpenIDScopeOptional bool

	// GrantManagementEnabled makes the token response carry the issued
	// grant_id (the Grant Management draft). Off by default so the
	// non-GM response shape is unchanged.
	GrantManagementEnabled bool

	// ClaimsParameterEnabled mirrors
	// [authorizeendpoint.Deps.ClaimsParameterEnabled] for the issuance
	// side: when false the endpoint ignores any OIDC Core 1.0 §5.5
	// payload persisted on the grant it is exchanging and derives the
	// id_token from the granted scopes alone. The gate reads the grant
	// rather than the request, so turning the parameter off also stops
	// grants established while it was still on — including the ones
	// reached through refresh rotation, which would otherwise keep
	// projecting indefinitely. The stored payload is left intact as
	// the record of what the user consented to. Zero value is false so
	// a Deps assembled without the flag fails closed.
	ClaimsParameterEnabled bool

	// IDTokenScopeClaims lists the scopes whose userinfo claims are also
	// written into the id_token when the response scope carries them. Empty
	// disables the projection.
	IDTokenScopeClaims []string

	// CustomScopeClaims maps a custom scope to the claim names it releases;
	// it feeds the IDTokenScopeClaims projection.
	CustomScopeClaims map[string][]string

	// SecretVerifier verifies confidential-client secrets. A nil value
	// installs the library default ([clientauth.Argon2id]) so deployments
	// that follow the reference posture need not wire one explicitly.
	SecretVerifier clientauth.SecretVerifier

	// AssertionVerifier verifies private_key_jwt assertions. A nil value
	// disables private_key_jwt support: requests that arrive with a
	// "client_assertion" parameter are rejected as invalid_client. Wire
	// an [clientauth.PrivateKeyJWTVerifier] (or a custom implementation) to
	// support the asymmetric authentication path.
	AssertionVerifier clientauth.AssertionVerifier

	// CertificateVerifier verifies RFC 8705 §2 mTLS client
	// authentication (tls_client_auth, self_signed_tls_client_auth). Nil
	// when feature.MTLS is off, which rejects a client registered for
	// either method as invalid_client.
	CertificateVerifier clientauth.CertificateVerifier

	// AllowedClientAuthMethods optionally restricts which client
	// authentication methods the endpoint accepts, regardless of the
	// registered client's stored TokenEndpointAuthMethod. Empty means
	// "no restriction"; non-empty means the chosen method must appear
	// in the list or the request fails with invalid_client. The OP
	// wires the slice from the active [profile.Profile] set so
	// FAPI 2.0 §3.1.3 is enforced uniformly across /token, /par,
	// /introspect, and /revoke.
	AllowedClientAuthMethods []clientauth.Method

	// Scopes is the read-only scope registry the handler consults
	// when accepting a refresh-time scope override. A nil value
	// disables only the per-scope AllowedClients allowlist check.
	Scopes *scoperegistry.Registry

	// AuthorizationDetailTypes is the RFC 9396 registry accepted at
	// /token. A non-empty map enables the authorization_details
	// request parameter for client_credentials and for authcode /
	// refresh reductions against the originating grant.
	AuthorizationDetailTypes map[string]authorizationdetails.Validator

	// RestrictDetailLocations refuses an element whose
	// "locations" is not within the client's registered resources. A
	// client with none registered may send only elements without one.
	RestrictDetailLocations bool

	// DPoP is the RFC 9449 proof verifier. A nil value disables DPoP
	// processing entirely: the handler ignores the "DPoP" header,
	// issues bearer tokens, and accepts unbound refresh requests.
	// When non-nil the handler verifies any presented proof, binds
	// the issued access token via cnf.jkt, and (for refresh) enforces
	// the proof against the bound thumbprint of the presented token.
	DPoP *dpop.Verifier

	// DPoPNonces is the RFC 9449 §8 nonce issuer consulted on the
	// `use_dpop_nonce` challenge response. A nil value omits the
	// "DPoP-Nonce" response header on the challenge but the JSON
	// envelope still carries error="use_dpop_nonce" so a debugger can
	// see the gate triggered. The expected wiring is one struct that
	// satisfies both [dpop.NonceVerifier] (consumed by [Deps.DPoP])
	// and [dpop.NonceIssuer] (this field) so issuance and validation
	// share a rotation pipeline.
	DPoPNonces dpop.NonceIssuer

	// DPoPHTU is the set of absolute URLs a DPoP proof's "htu" must name
	// at this endpoint: what discovery advertises for it, plus its RFC
	// 8705 mtls_endpoint_aliases URL when one is configured. Empty falls
	// back to the request-derived URL ([dpop.Gate.HTU]).
	DPoPHTU []string

	// MTLS is the RFC 8705 client-certificate verifier. A nil value
	// disables mTLS binding entirely: the handler ignores any
	// presented client cert, issues bearer tokens, and accepts
	// refresh requests without checking a thumbprint. When non-nil
	// AND a cert is presented at issuance, the issued access token
	// carries cnf.x5t#S256 and the persisted refresh token records
	// the same thumbprint so subsequent refreshes are gated on the
	// same cert.
	//
	// When BOTH a DPoP proof and a client certificate are presented at
	// /token, the issued token carries both confirmation members —
	// cnf.jkt (DPoP) and cnf.x5t#S256 (mTLS) — per RFC 7800 §3, which
	// admits a multi-member cnf (see tokenBinding.confirmation). The
	// token_type stays "DPoP" (tokenBinding.tokenTypeFor), and a holder
	// must satisfy whichever binding the verifying party checks.
	// Presenting both is an unusual deployment (mTLS transport plus a
	// DPoP header); the common case carries exactly one member.
	MTLS *mtls.Verifier

	// RequireSenderConstrainedTokens, when true, makes the endpoint
	// refuse to issue an access token unless the inbound request
	// carried either a verifiable DPoP proof or a verifiable client
	// certificate (so the issued cnf claim is non-empty). Empty
	// bindings collapse onto an "invalid_request" wire response so
	// FAPI 2.0 §3.1.4 is uniformly enforced
	// across all three grant types. The flag is plumbed by the OP
	// wiring layer when any FAPI2 [profile.Profile] is active; the
	// build-time profile validator already gates DPoP|MTLS feature
	// enable, so a runtime "no proof presented" is the only way to
	// trip this branch.
	RequireSenderConstrainedTokens bool

	// AccessTokens is the [store.AccessTokenRegistry] consulted on
	// every issued access token (RFC 6749 §4.1.2 / RFC 6819 §5.2.1.1
	// code-replay revocation). The handler calls Register from each
	// grant path and RevokeByGrant from the code-replay cascade. A
	// nil value disables the registry entirely: the endpoint reverts
	// to the legacy behaviour where issued
	// access tokens carry no shadow row, code replay revokes only
	// refresh tokens, and userinfo / introspection / revocation
	// cannot reject a token that has not yet expired. The library
	// wires a non-nil registry from the configured [op.Store]; tests
	// that exercise the token endpoint directly may leave it nil to
	// preserve the legacy shape.
	AccessTokens store.AccessTokenRegistry

	// OpaqueAccessTokens is the [store.OpaqueAccessTokenStore] the
	// opaque-format issuance path persists shadow rows in. A nil value
	// disables the opaque path; combined with a non-nil
	// AccessTokenFormatFor that returns [store.AccessTokenFormatOpaque]
	// for some audience, the issuance call site is expected to fall back
	// onto the JWT path so a partial wiring cannot panic at runtime. The
	// library wires a non-nil substore from the configured [op.Store]
	// only when [op.WithAccessTokenFormat] (or
	// [op.WithAccessTokenFormatPerAudience]) selects opaque; the
	// fail-fast validator at op.New rejects opaque-without-substore
	// configurations.
	OpaqueAccessTokens store.OpaqueAccessTokenStore

	// AccessTokenFormatFor resolves the access-token format the issuance
	// path applies to a request whose RFC 8707 resource indicator is
	// resource. The empty resource string signals "no resource parameter
	// on the request"; callers pass it through and the function MUST
	// return the global default in that case. A nil function defers to
	// [store.AccessTokenFormatJWT] for every audience so the legacy
	// behaviour (RFC 9068 JWT access tokens) is preserved when the
	// wiring layer omits the dependency.
	AccessTokenFormatFor func(resource string) store.AccessTokenFormat

	// GrantRevocations is the [store.GrantRevocationStore] consulted by
	// the grant-tombstone JWT access-token revocation strategy. Cascades
	// write a per-grant tombstone here rather than one shadow row per AT
	// under that grant; the issuance path also consults the substore to
	// refuse minting under a tombstoned grant. A nil value disables the
	// substore entirely; the strategy then falls back to whichever
	// legacy behaviour [RevocationStrategy] selects. The library wires a
	// non-nil substore from the configured [op.Store] when the embedder
	// pins [op.RevocationStrategyGrantTombstone] (default).
	GrantRevocations store.GrantRevocationStore

	// RevocationStrategy selects the JWT access-token revocation shape.
	// The zero value is [store.RevocationStrategyGrantTombstone], which
	// is the documented default; the library wires this from
	// [op.WithAccessTokenRevocationStrategy]. The opaque path is
	// unaffected because opaque tokens are intrinsically per-token in
	// storage.
	RevocationStrategy store.AccessTokenRevocationStrategy

	// Audit is the structured audit-event sink. A nil Emitter falls
	// back to [audit.Discard] so the handler can call the emitter
	// unconditionally. The token endpoint emits "token.issued"
	// (authcode-derived refresh token minted) and "token.refreshed"
	// (refresh-token rotation) — both carry an offline_access
	// boolean and a ttl_bucket value in Extras so SOC tooling can
	// distinguish the long-lived OIDC Core 1.0 §11 bucket from the
	// conventional rotation cadence.
	Audit audit.Emitter

	// CustomGrants is the dispatcher the handler consults when the
	// request's grant_type matches none of the built-in cases. A
	// nil value disables the surface entirely; the request is
	// rejected with unsupported_grant_type. The op layer constructs
	// the dispatcher from the [op.WithCustomGrant] registrations
	// at provider build time.
	CustomGrants *customgrant.Dispatcher

	// DeviceCodes is the substore for RFC 8628 device-authorization
	// records. The token-endpoint device_code grant looks records
	// up by device_code, applies the polling discipline, and
	// atomically consumes the row before issuing credentials. A
	// nil value disables the device_code grant entirely: requests
	// arriving with grant_type=urn:ietf:params:oauth:grant-type:
	// device_code are rejected with unsupported_grant_type. The
	// op-layer wiring guards op.WithDeviceCodeGrant against the
	// nil-substore case at construction time so a deployment that
	// opts into the grant cannot reach the runtime nil-check.
	DeviceCodes store.DeviceCodeStore

	// CIBARequests is the substore for OpenID Connect CIBA records.
	// The token-endpoint CIBA grant looks records up by auth_req_id,
	// applies the polling discipline, and atomically consumes the row
	// before issuing credentials. A nil value disables the CIBA grant
	// entirely: requests arriving with grant_type=urn:openid:params:
	// grant-type:ciba are rejected with unsupported_grant_type. The
	// op-layer wiring guards op.WithCIBAGrant against the nil-substore case
	// at construction time so a deployment that opts into the grant
	// cannot reach the runtime nil-check.
	CIBARequests store.CIBARequestStore

	// CIBAMaxPollViolations overrides the strike threshold above which
	// the token endpoint locks a CIBA record by calling Deny with
	// reason "poll_abuse". Zero falls back to the library default
	// ([ciba.MaxPollViolations], currently 5).
	CIBAMaxPollViolations uint8

	// JWTBearer verifies RFC 7523 §2.1 authorization grant assertions,
	// including the ID-JAG profile. A nil value disables the jwt-bearer
	// grant: requests carrying its grant_type are rejected with
	// unsupported_grant_type. The op layer wires it from
	// [op.WithJWTBearerGrant] together with the two fields below.
	JWTBearer *assertiongrant.Verifier

	// ResolveAssertionSubject maps a verified assertion subject onto the
	// local subject the access token is minted for. Returning
	// [assertiongrant.ErrUnknownSubject] answers access_denied; any other
	// error, or an empty subject, answers server_error. Required when
	// JWTBearer is set.
	ResolveAssertionSubject func(ctx context.Context, s assertiongrant.Subject) (string, error)

	// JWTBearerAllowedClients returns the client_ids permitted to redeem
	// assertions from issuer, or nil when issuer is not configured.
	// Required when JWTBearer is set.
	JWTBearerAllowedClients func(issuer string) []string

	// EnabledGrants is the set of wire grant_type values the Provider
	// accepts, in the same membership the discovery document advertises
	// through grant_types_supported (built-ins plus registered custom
	// grant names). A grant_type outside the set is rejected with
	// unsupported_grant_type before dispatch, so no handler runs and no
	// credential record is read, consumed or mutated.
	//
	// A nil set disables the gate. The op layer always populates it from
	// the same projection that feeds discovery, which is what keeps the
	// two from disagreeing; the nil arm exists for the in-package tests
	// that assemble Deps by hand around one grant.
	EnabledGrants []string

	// ClientEncJWKs resolves the RP's encryption recipient when the
	// client registered id_token_encrypted_response_alg / _enc. The
	// resolver wraps an issued id_token in a JWE addressed to the
	// RP's `use=enc` key (OIDC Core 1.0 §10.2). A nil value disables
	// outbound id_token encryption.
	ClientEncJWKs *clientencjwks.Resolver

	// idTokenKey, when set, is the recipient of an encrypted id_token, looked
	// up before the transaction these deps are bound to.
	idTokenKey *clientencjwks.Recipient

	// faults follows the request being served; [Handler] sets it.
	faults *faultSink
}

// Handler returns the HTTP handler the OP mounts at its token endpoint.
// The returned handler is safe for concurrent use; deps MUST NOT be
// mutated after the call.
func Handler(deps Deps) http.Handler {
	resolved := resolveDeps(deps)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		perRequest := resolved
		perRequest.faults = &faultSink{}
		serve(w, r, perRequest)
	})
}

// acceptTokenRequest applies every check that precedes grant dispatch:
// the request shape, the form body, the single-valued parameter rule and
// the configured grant set. It reports the requested grant_type and
// whether dispatch may proceed, having already written the error
// response when it may not.
func acceptTokenRequest(w http.ResponseWriter, r *http.Request, deps Deps) (string, bool) {
	if !endpointsupport.ParseFormRequest(w, r, tokenSingleValuedParams) {
		return "", false
	}
	dropValuelessParams(r.PostForm)
	grantType := r.PostForm.Get("grant_type")
	if grantType != "" && !deps.grantEnabled(grantType) {
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errUnsupportedGrantType,
			"grant_type is not supported")
		return "", false
	}
	return grantType, true
}

// dropValuelessParams removes every parameter sent without a value, which
// RFC 6749 §3.2 treats as omitted. A name repeated with and without a
// value is kept whole, so the repetition rules still see it.
func dropValuelessParams(form url.Values) {
	maps.DeleteFunc(form, func(_ string, values []string) bool {
		return !slices.ContainsFunc(values, func(v string) bool { return v != "" })
	})
}

// serve is the request-scoped entry point. It admits the request through
// [acceptTokenRequest], dispatches on grant_type, and writes the
// response.
func serve(w http.ResponseWriter, r *http.Request, deps Deps) {
	grantType, ok := acceptTokenRequest(w, r, deps)
	if !ok {
		return
	}
	switch grantType {
	case "":
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidRequest, "grant_type is required")
	case grantTypeAuthorizationCode:
		handleAuthorizationCode(w, r, deps)
	case grantTypeRefreshToken:
		handleRefreshToken(w, r, deps)
	case grantTypeClientCredentials:
		handleClientCredentials(w, r, deps)
	case grantTypeDeviceCode:
		handleDeviceCode(w, r, deps)
	case grantTypeCIBA:
		handleCIBA(w, r, deps)
	case grantTypeJWTBearer:
		handleJWTBearer(w, r, deps)
	default:
		if deps.CustomGrants != nil && deps.CustomGrants.HasHandler(grantType) {
			handleCustomGrant(w, r, deps, grantType)
			return
		}
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errUnsupportedGrantType,
			"grant_type is not supported")
	}
}

// resolveDeps fills in defaults the caller chose to omit. The returned
// value is a fresh copy; the caller's [Deps] is not mutated.
func resolveDeps(d Deps) Deps {
	if d.AccessTokenTTL <= 0 {
		d.AccessTokenTTL = timex.AccessTokenTTLDefault
	}
	if d.RefreshTokenTTL <= 0 {
		d.RefreshTokenTTL = timex.RefreshTokenTTLDefault
	}
	if d.SecretVerifier == nil {
		d.SecretVerifier = &clientauth.Argon2id{}
	}
	return d
}

// now returns the wall-clock reading for this request, falling back to
// the system clock when [Deps.Clock] is nil.
func (d *Deps) now() time.Time {
	return timex.OrSystem(d.Clock).Now()
}

// idTokenClaims returns the id_token claims every grant shares: issuer,
// subject, the client as sole audience, and the issue and expiry instants.
func (d *Deps) idTokenClaims(subject, clientID string, now time.Time) tokens.IDTokenClaims {
	return tokens.IDTokenClaims{
		Issuer:    d.Issuer,
		Subject:   subject,
		Audience:  []string{clientID},
		IssuedAt:  now.Unix(),
		ExpiresAt: tokens.ExpiresIn(now, defaultIDTokenTTL),
	}
}

// audit returns the configured audit sink, or a [audit.Discard]
// emitter so call sites can invoke Emit unconditionally.
func (d *Deps) audit() audit.Emitter {
	return audit.OrDiscard(d.Audit)
}

// ttlBucketFor returns the audit-extras label naming which TTL
// bucket the refresh token will land in. Reads
// [Deps.RefreshTokenOfflineTTL] alongside the granted scope; an
// embedder that did not configure the offline-specific TTL falls
// onto the default bucket regardless of scope so the audit signal
// matches the actual lifetime applied at issuance.
func ttlBucketFor(deps Deps, scope []string) string {
	if offlineTTLApplies(deps, scope) {
		return ttlBucketOffline
	}
	return ttlBucketDefault
}

// successResponse is the §5.1 token-endpoint response body shared by
// every successful grant. Optional fields (refresh_token, id_token) are
// omitempty so the wire form matches the spec's "MUST/MAY" guidance.
type successResponse struct {
	AccessToken          string           `json:"access_token"`
	TokenType            string           `json:"token_type"`
	ExpiresIn            int64            `json:"expires_in"`
	RefreshToken         string           `json:"refresh_token,omitempty"`
	IDToken              string           `json:"id_token,omitempty"`
	Scope                string           `json:"scope,omitempty"`
	AuthorizationDetails []map[string]any `json:"authorization_details,omitempty"`
	GrantID              string           `json:"grant_id,omitempty"`
	IssuedTokenType      string           `json:"issued_token_type,omitempty"`
}

// writeSuccess marshals body and writes it with the cache-control and
// content-type headers the token endpoint owes every response.
func writeSuccess(w http.ResponseWriter, body successResponse) {
	httpx.StampNoStore(w)
	// gosec G117 flags the AccessToken field name as "secret-shaped";
	// the field name is required by RFC 6749 §5.1 and the token is the
	// purpose of this response. There is no leak: the value is delivered
	// over TLS to the authenticated client only.
	_ = httpx.WriteJSON(w, http.StatusOK, body)
}

// authenticate resolves the client credentials carried by the request,
// looks the client up in the registry, and verifies the credentials. The
// helper delegates to a per-request [endpointsupport.AuthenticateClient] so
// the token endpoint shares an identical authentication contract with
// the PAR (and any future) endpoint.
//
// The function emits its own response on every failure path so the
// caller only checks the bool: false means "stop, response written".
// Each failure path also raises a "client_authn.failure" audit event so
// SOC tooling can spot probing for a known client_id even though RFC
// 6749 §5.2 mandates the wire response stays at the generic
// "invalid_client" code.
func authenticate(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	deps Deps,
) (*store.Client, *clientauth.Credentials, bool) {
	return endpointsupport.AuthenticateClient(ctx, w, r,
		endpointsupport.AuthenticateOpts{
			Clients:             deps.Clients,
			SecretVerifier:      deps.SecretVerifier,
			AssertionVerifier:   deps.AssertionVerifier,
			CertificateVerifier: deps.CertificateVerifier,
			AllowedMethods:      deps.AllowedClientAuthMethods,
			Now:                 deps.now(),
			Audit:               deps.audit(),
			Endpoint:            auditevent.EndpointToken,
		},
		endpointsupport.AuditAuthnFailure(ctx, deps.audit(), endpointsupport.EventClientAuthnFailure,
			"client authentication failed at token endpoint"),
	)
}

// refreshScopePolicy is the scope half of the refresh-token issuance
// gate: the two deployment flags that decide which granted scopes
// qualify. It is a struct rather than a pair of bool parameters so the
// call sites read as policy rather than as positional flags.
type refreshScopePolicy struct {
	// StrictOfflineAccess additionally requires "offline_access" in the
	// granted scope (op.WithStrictOfflineAccess).
	StrictOfflineAccess bool

	// OpenIDScopeOptional drops the "openid" requirement so plain
	// OAuth 2.0 grants qualify (op.WithOpenIDScopeOptional).
	OpenIDScopeOptional bool
}

// refreshPolicy projects the deployment flags the refresh-token
// issuance gate consults.
func (d *Deps) refreshPolicy() refreshScopePolicy {
	return refreshScopePolicy{
		StrictOfflineAccess: d.StrictOfflineAccess,
		OpenIDScopeOptional: d.OpenIDScopeOptional,
	}
}

// clientPermitsRefresh reports whether the registered client may
// receive refresh tokens. The lax reading of OIDC Core 1.0 §11 is the
// historical default: a refresh token is issued when "refresh_token"
// is in the client's GrantTypes AND the granted scope includes
// "openid". When policy.StrictOfflineAccess is true the gate
// additionally requires "offline_access" in scope, matching the strict
// reading of §11. When policy.OpenIDScopeOptional is true the "openid"
// precondition is lifted, because the deployment deliberately serves
// non-OIDC grants whose scope never carries it.
func clientPermitsRefresh(c *store.Client, scope []string, policy refreshScopePolicy) bool {
	if !policy.OpenIDScopeOptional && !oidcscope.ContainsOpenID(scope) {
		return false
	}
	if policy.StrictOfflineAccess && !oidcscope.ContainsOfflineAccess(scope) {
		return false
	}
	return clientRegisteredForRefresh(c)
}

// clientRegisteredForRefresh is the registration half of the refresh
// eligibility test, without the scope policy. Rotation re-applies it:
// the client's registration can be narrowed while a chain is live, and
// a successor minted after that narrowing would extend a grant the
// operator has just withdrawn.
func clientRegisteredForRefresh(c *store.Client) bool {
	return c != nil && slices.Contains(c.GrantTypes, grantTypeRefreshToken)
}

// refreshIssuanceEnabled reports whether this Provider may mint refresh
// tokens for the client at all — the provider-level grant set and the
// client's registration must both include refresh_token. It gates both
// first issuance (every grant that can attach one) and rotation, so
// removing the grant stops an existing chain rather than only stopping
// new ones.
func (d *Deps) refreshIssuanceEnabled(c *store.Client) bool {
	return d.refreshIssuanceBlockedReason(c) == ""
}

// refreshIssuanceBlockedReason names the half of [refreshIssuanceEnabled]
// that refuses issuance, or the empty string when neither does. Issuance
// paths that audit the refusal report this value so the record separates
// "the operator turned the grant off provider-wide" from "this client is
// not registered for it".
func (d *Deps) refreshIssuanceBlockedReason(c *store.Client) string {
	switch {
	case !d.grantEnabled(grantTypeRefreshToken):
		return refreshDropProviderGrantDisabled
	case !clientRegisteredForRefresh(c):
		return refreshDropClientNotRegistered
	default:
		return ""
	}
}

// offlineTTLApplies reports whether the offline-specific refresh TTL governs
// a token issued under scope.
func offlineTTLApplies(deps Deps, scope []string) bool {
	return deps.RefreshTokenOfflineTTL > 0 && oidcscope.ContainsOfflineAccess(scope)
}

// pickRefreshTokenTTL returns the TTL the handler uses for a refresh
// token issued or rotated under the supplied scope. The offline TTL
// applies when the granted scope contains "offline_access" AND the
// embedder configured a non-zero RefreshTokenOfflineTTL. Otherwise
// the handler falls back to RefreshTokenTTL (which itself falls back
// to [timex.RefreshTokenTTLDefault] via resolveDeps).
func pickRefreshTokenTTL(deps Deps, scope []string) time.Duration {
	if offlineTTLApplies(deps, scope) {
		return deps.RefreshTokenOfflineTTL
	}
	return deps.RefreshTokenTTL
}

// activeSigningKey returns the package-local signing key the handler
// uses to mint id_tokens and access tokens. It is recomputed on every
// request because the keyset is immutable per construction; the helper
// exists so the call sites do not duplicate the boundary copy.
func activeSigningKey(deps Deps) tokens.SigningKey {
	return tokens.FromInternalEntry(deps.Keys.Active())
}
