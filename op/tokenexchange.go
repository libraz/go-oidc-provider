package op

import (
	"context"
	"crypto/x509"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TokenExchangeGrantType is the wire URN the token endpoint matches
// against the grant_type parameter for RFC 8693 token-exchange
// requests. The constant is exported so embedders writing their own
// admission control or telemetry can compare without duplicating the
// literal.
//
// Stable since v1.0.
const TokenExchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange" //nolint:gosec // URN, not a credential

// TokenExchangePolicy decides which subject / actor combinations may
// exchange tokens, and what the issued credential may carry. The
// interface is the embedder seam mandated by [WithTokenExchangeGrant];
// the provider rejects op.New when the option is supplied with a nil
// policy, so deployments cannot accidentally enable token-exchange
// without a deny-by-default hook.
//
// The provider runs every structural check (subject_token /
// actor_token verification, audience normalisation, scope downscope,
// audience filtering against client.Resources, TTL ceiling, act
// chain construction, cnf rebinding) before invoking [Allow]. The
// policy therefore never sees a request the provider would reject
// anyway; implementations focus on business rules — tenant
// isolation, client-pair allowlists, rate-of-exchange budgets,
// request-context risk scoring.
//
// Stable since v1.0.
type TokenExchangePolicy interface {
	// Allow is invoked once per token-exchange request after the
	// provider has resolved both tokens, normalised the audience,
	// and computed the default downscope set. The returned values
	// drive the issuance:
	//
	//   - A nil decision and nil error allow the exchange with
	//     every provider-computed default.
	//   - A non-nil decision and nil error allow the exchange with
	//     the named overrides (any zero-value field falls through
	//     to the provider default).
	//   - A non-nil error of type [*Error] denies the exchange and
	//     is preserved verbatim in the wire response. A policy that
	//     could not decide, because a backend failed, returns one with
	//     the code server_error or temporarily_unavailable: the client
	//     gets a 500 and audit.EndpointServerError is raised.
	//   - A non-nil error of any other type collapses to
	//     invalid_grant on the wire, so the client takes a failed
	//     backend for a denial; the original cause is logged
	//     server-side only.
	//
	// The callback runs in the request goroutine. Implementations
	// that consult external systems SHOULD wrap the body in
	// [context.WithTimeout] — the provider does not impose its own
	// deadline because policy latency profiles are deployment-
	// specific.
	Allow(ctx context.Context, req TokenExchangeRequest) (*TokenExchangeDecision, error)
}

// TokenExchangeRequest is the read-only projection passed to a
// [TokenExchangePolicy.Allow] call. Fields mirror RFC 8693 §2.1 with
// the entities resolved against the provider's stores. Handlers MUST
// NOT mutate any embedded slice or map; the provider retains the
// references for audit emission.
//
// Stable since v1.0.
type TokenExchangeRequest struct {
	// Client is the authenticated calling client — the principal
	// that submitted the token-exchange request. Non-nil; the
	// provider has already verified credentials and grant_type
	// allowance before reaching the policy.
	Client *store.Client

	// Subject is the resource owner the issued token will name in
	// its sub claim, resolved from subject_token. Non-zero on every
	// invocation; an unresolved subject is rejected structurally
	// before the policy runs.
	Subject Subject

	// SubjectToken is the read-only view of the verified
	// subject_token (type, scope, audience, expiry, confirmation).
	SubjectToken SubjectTokenView

	// Actor is the resolved actor identity for delegation requests,
	// nil for impersonation and self-exchange. When non-nil, the
	// value differs from [Subject]; a request whose actor_token
	// resolves to the same identity as the subject is rejected
	// before the policy runs.
	Actor *Subject

	// ActorToken is the read-only view of the verified actor_token,
	// nil when [Actor] is nil. The act chain the issued token will
	// carry — the actor nesting the subject_token's prior actors —
	// has already been checked against the provider's nesting limit.
	ActorToken *SubjectTokenView

	// RequestedAudience is the audience list after RFC 8707 §2
	// normalisation (lowercase scheme + host, trailing-slash
	// stripped) and after default-fill from the subject_token's
	// audience when the request omitted the parameter. Non-empty
	// on every invocation.
	RequestedAudience []string

	// RequestedScope is the requested scope list, or the
	// subject_token's scope narrowed to the calling client's
	// registered scopes when the request omitted the parameter. An
	// explicit request naming a scope the client is not registered
	// for is rejected as invalid_scope before the policy runs; the
	// policy may only narrow the set further.
	RequestedScope []string

	// DPoP is the public projection of the verified RFC 9449 proof
	// when the request presented one; nil otherwise. The provider
	// has already verified the proof and consumed the jti by the
	// time the policy runs. The issued token's cnf binding will be
	// stamped from this proof, not from the subject_token's
	// original confirmation.
	DPoP *DPoPProof

	// MTLSCert is the request's verified leaf certificate when the
	// calling client authenticated via RFC 8705 mTLS, nil
	// otherwise. The issued token's cnf.x5t#S256 will be the SHA-256
	// thumbprint of this certificate.
	MTLSCert *x509.Certificate
}

// TokenExchangeDecision carries the policy-side overrides applied to
// the provider-computed defaults. Every field is optional; a zero or
// nil value means "keep the provider default". The interpretation of
// each field is documented inline; cross-cutting rules (scope
// subset, audience subset, TTL ceiling) are enforced even when the
// policy returns explicit overrides — the values supplied here may
// only narrow, never broaden.
//
// Stable since v1.0.
type TokenExchangeDecision struct {
	// GrantedScope, when non-empty, replaces the provider-computed
	// scope set. The supplied entries MUST be a subset of
	// [TokenExchangeRequest.RequestedScope]; a value naming a scope
	// outside that set yields invalid_scope on the wire.
	GrantedScope []string

	// GrantedAudience, when non-empty, replaces the
	// provider-computed audience set. The supplied entries MUST be
	// a subset of [TokenExchangeRequest.RequestedAudience]; a value
	// naming an audience outside that set yields invalid_target on
	// the wire.
	GrantedAudience []string

	// GrantedTTL, when positive, narrows the issued access-token
	// lifetime below the provider-computed cap. A value greater than
	// the cap is truncated to it and recorded with an
	// audit.TokenExchangeTTLCapped event; a zero or negative value
	// leaves the provider-computed lifetime unchanged. A positive value
	// under one second yields server_error.
	GrantedTTL time.Duration

	// IssueIDToken, when non-nil, overrides the provider's
	// id_token-emission default. The default is true when the
	// subject_token was an id_token and false otherwise; the
	// policy may force either direction.
	IssueIDToken *bool

	// IssueRefreshToken, when non-nil, overrides the provider's
	// refresh_token-emission default. The zero value (nil) means
	// "no refresh token issued"; the policy MUST set the field to a
	// non-nil pointer-to-true to opt in. RFC 8693 §2.2.1 makes the
	// refresh_token response parameter OPTIONAL precisely because
	// chained delegations should not silently extend their reach
	// past the subject_token's lifetime — the provider stays on
	// that posture by default.
	//
	// The pointer shape exists so an embedder cannot conflate
	// "field unset" with "field set to false"; both deny issuance,
	// but only the explicit *bool pointer-to-true opts in. Use
	// [PtrBool] for a one-line literal:
	//
	//	decision := &op.TokenExchangeDecision{
	//	    IssueRefreshToken: op.PtrBool(true),
	//	}
	//
	// A refresh token actually issued is audited via the
	// audit.TokenExchangeRefreshIssued event; one an issuance gate
	// withholds emits audit.CustomGrantRefreshDropped instead. The
	// opt-in contract is pinned by catalog row TX-021.
	IssueRefreshToken *bool

	// ExtraClaims are merged into the issued access token (and every
	// access token a refresh of the chain mints) and into the id_token
	// the provider signs when [IssueIDToken] resolves to true. The
	// reserved-claim filter applies: keys naming protocol-managed
	// claims (iss / sub / aud / iat / exp / auth_time / nonce / acr /
	// amr / azp / at_hash / c_hash / sid / client_id / jti / scope /
	// gid / authorization_details / userinfo_claims / act / cnf) are
	// dropped without error so the policy cannot rewrite the act chain,
	// hijack the sub, or forge the proof-of-possession binding. Claims
	// whose JSON is not Unicode text or holds a NUL character, or that cannot
	// be encoded, answer server_error.
	ExtraClaims map[string]any
}

// SubjectTokenView is the read-only projection of a verified
// subject_token or actor_token handed to a [TokenExchangePolicy].
// The fields are populated from the provider's stores
// ([store.AccessTokenRegistry] for JWT access tokens,
// [store.OpaqueAccessTokenStore] for opaque access tokens, and for
// id_tokens the active signing keyset for verification plus
// [store.GrantStore] for the scope the signature cannot carry) so the
// policy can read scope, audience, and binding metadata without
// re-implementing verification.
//
// An id_token issued to a client enrolled for pairwise subjects
// (OpenID Connect Core 1.0 §8.1) cannot be exchanged: its "sub" is the
// projected per-client value while the grant record holds the
// OP-internal subject, so no grant resolves and the exchange is
// refused rather than proceeding on rights the provider cannot
// establish.
//
// Stable since v1.0.
type SubjectTokenView struct {
	// Type is the URN that named this token in the wire request:
	// urn:ietf:params:oauth:token-type:access_token,
	// urn:ietf:params:oauth:token-type:jwt, or
	// urn:ietf:params:oauth:token-type:id_token. The provider
	// rejects any other value before the policy runs.
	Type string

	// ClientID is the identifier of the client the original token
	// was issued to. Used by self-exchange detection: when this
	// matches [TokenExchangeRequest.Client.ID], no act entry is
	// added for the calling client.
	ClientID string

	// Scope is the scope set backing the original token. An access
	// token carries its own scope claim and that is what appears
	// here. An id_token does not: it has no scope claim, so the
	// provider reads the scope from the durable grant the id_token's
	// subject and client resolve to — the consent the user actually
	// gave. Either way the provider has already verified the
	// requested scope is a subset of this value; policies inspect it
	// for risk-scoring or audit context.
	//
	// Because the id_token path goes through the grant, an exchange
	// stops working the moment consent is withdrawn, and it can never
	// yield more than the client would get by refreshing that grant.
	Scope []string

	// Audience is the audience set the original token carried.
	// Each entry is in its RFC 8707 §2 normalised form.
	Audience []string

	// ExpiresAt is the wall-clock time the original token expires.
	// The provider has already verified the value is in the
	// future; the policy may inspect the remaining TTL when
	// deciding whether to issue a shorter-lived exchange.
	ExpiresAt time.Time

	// Confirmation is the cnf claim the original token carried, or
	// nil when the token was unbound. The provider does not require
	// the issued token to inherit the binding mode (RFC 8693 is
	// silent on this and the rebinding to the request's own DPoP /
	// mTLS credential is the natural read), but policies that want
	// to refuse the unbind transition can read this field.
	Confirmation *ConfirmationProof

	// ActChainDepth is the number of nested act levels already
	// present on this token. The provider has already verified
	// that one more level (the calling actor) would not exceed
	// the maximum chain depth.
	ActChainDepth int
}

// PtrBool returns a pointer to v. The helper exists so embedders
// constructing decisions whose [TokenExchangeDecision.IssueRefreshToken]
// or [TokenExchangeDecision.IssueIDToken] field needs an explicit
// boolean override can avoid the awkward two-line address-of-local
// idiom:
//
//	yes := true
//	decision := &op.TokenExchangeDecision{IssueRefreshToken: &yes}
//
// collapses to:
//
//	decision := &op.TokenExchangeDecision{IssueRefreshToken: op.PtrBool(true)}
//
// The helper is intentionally generic in name so future *bool fields
// across the public API can reuse it.
//
// Stable since v1.0.
func PtrBool(v bool) *bool { return &v }

// ConfirmationProof is the public projection of an RFC 7800 cnf
// claim from a verified subject_token or actor_token. Either, both
// or neither of [JKT] and [X5tS256] may be non-empty (a dual-bound
// token carries both) and every populated member is enforced; both
// empty means the token was unbound (the cnf claim was absent).
//
// Stable since v1.0.
type ConfirmationProof struct {
	// JKT is the RFC 7638 SHA-256 thumbprint of the DPoP key the
	// original token was bound to, base64url-no-pad. Empty when
	// the token did not carry cnf.jkt.
	JKT string

	// X5tS256 is the SHA-256 thumbprint of the mTLS leaf
	// certificate the original token was bound to, base64url-no-
	// pad. Empty when the token did not carry cnf.x5t#S256.
	X5tS256 string
}
