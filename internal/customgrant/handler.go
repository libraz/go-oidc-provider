package customgrant

import (
	"context"
	"crypto/x509"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// Handler is the dispatch surface the op-supplied adapter satisfies.
// The shape mirrors op.CustomGrantHandler exactly; the indirection
// exists so internal/* code does not need to import the op package.
type Handler interface {
	// Name returns the grant_type URN the handler answers to. The
	// value is matched byte-for-byte against the request's
	// grant_type parameter; callers MUST guarantee uniqueness across
	// the registered handler set.
	Name() string

	// ParamPolicy returns the parameter-handling policy the
	// dispatcher enforces before [Handle] runs. The value is read
	// once, when the dispatcher is constructed.
	ParamPolicy() ParamPolicy

	// Handle executes the grant. The dispatcher guarantees the
	// invariants documented on op.CustomGrantHandler before this
	// method runs: client authenticated, parameters parsed under
	// the policy, DPoP / mTLS verified.
	Handle(ctx context.Context, req Request) (Response, error)
}

// ParamPolicy mirrors op.ParamPolicy. See the public type for the
// authoritative documentation.
type ParamPolicy struct {
	// Allowed names the parameters [Handler.Handle] reads. Values
	// are matched case-sensitively; unknown parameters yield
	// invalid_request.
	Allowed []string

	// DupesAllowed is the subset of [Allowed] that admits repeated
	// values. The dispatcher rejects names that match the
	// security-sensitive parameter list at the option layer
	// (op.WithCustomGrant); the field exists here so dispatch-time
	// lookups stay self-contained.
	DupesAllowed []string
}

// Request is the input the dispatcher hands to a handler. The struct
// is read-only by contract; handlers MUST NOT mutate the embedded
// values.
type Request struct {
	// Client is the authenticated client record. Non-nil; the
	// dispatcher rejects unauthenticated requests before invoking
	// the handler.
	Client *store.Client

	// SubjectID is the resolved subject identifier when the caller
	// knows one before dispatch, empty for delegation-style grants
	// (token-exchange impersonation, client_credentials-style flows
	// where the client owns the identity). The dispatcher does not
	// project this through a SubjectGenerator — the handler is
	// expected to resolve identity using whatever store hooks the
	// embedder configured.
	//
	// The token endpoint authenticates a client, not an end user, and
	// a custom grant_type carries no OP-interpretable subject
	// reference, so the wire caller leaves this empty on every
	// dispatch. Handlers that act on behalf of a user MUST derive the
	// subject themselves and return it on [Response.Subject] or
	// [BoundAccessToken.Subject], which is where the wire layer reads
	// the subject back from.
	SubjectID string

	// AuthTime is the wall-clock time the subject most recently
	// authenticated. Zero when [SubjectID] is empty, which is every
	// dispatch the token endpoint drives; handlers report authentication
	// time on [Response.AuthTime] instead.
	AuthTime time.Time

	// Form contains the parsed token-endpoint parameters the
	// [ParamPolicy] admitted. Single-value parameters appear with
	// a one-element slice; [DupesAllowed] parameters may appear
	// with up to [DupCap] values.
	Form map[string][]string

	// DPoPJKT is the RFC 7638 thumbprint of a verified DPoP proof,
	// empty when the request did not present one. The dispatcher
	// has already invoked the verifier; handlers MUST NOT re-verify.
	DPoPJKT string

	// DPoPJTI is the proof's "jti" claim; empty when DPoPJKT is
	// empty. Useful for audit emission only — the replay store has
	// already marked the value consumed.
	DPoPJTI string

	// MTLSCert is the verified client leaf certificate when the
	// request authenticated via RFC 8705 mTLS, nil otherwise. The
	// dispatcher has already verified the chain and bound the
	// client_id; handlers thread the certificate into the response
	// so the dispatcher stamps cnf.x5t#S256 on the issued access
	// token.
	MTLSCert *x509.Certificate

	// RequestedScope is the value of the "scope" form parameter (RFC
	// 6749 §3.3), already split on ASCII space. The dispatcher
	// populates the slice from the inbound form; handlers that need
	// to participate in scope decisions read it directly. Empty when
	// the request did not carry a "scope" parameter.
	RequestedScope []string
}

// Response is the result a handler returns. The dispatcher validates
// and re-shapes the values before persisting and writing the wire
// response: TTL truncation, scope intersection, audience intersection,
// id_token signing from ExtraClaims when IDToken is empty.
type Response struct {
	// AccessToken is the opaque or JWT-shape access token written
	// verbatim. Mutually exclusive with [BoundAccessToken]; setting
	// both is rejected with [ErrConflictingAccessTokenForms].
	AccessToken string

	// BoundAccessToken, when non-nil, instructs the wire layer to
	// mint a JWT access token with cnf binding stamped automatically.
	// Mutually exclusive with [AccessToken]; setting both is rejected
	// with [ErrConflictingAccessTokenForms]. Mirror of
	// op.BoundAccessToken — see that type for the authoritative
	// documentation.
	BoundAccessToken *BoundAccessToken

	// AccessTokenTTL is the lifetime the dispatcher caps to the
	// global access-token TTL before issuance. Zero means the handler
	// stated no lifetime; the wire layer substitutes the global TTL so
	// an omitted value never ships as expires_in: 0.
	AccessTokenTTL time.Duration

	// IssueRefreshToken asks the wire layer to mint and persist a
	// refresh token bound to the issued access token's grant identity.
	// The OP owns the credential; handlers signal intent only. Mirror
	// of op.CustomGrantResponse.IssueRefreshToken — see that field for
	// the authoritative documentation and the issuance gate.
	IssueRefreshToken bool

	// IssueIDToken permits the wire layer to sign an id_token of its
	// own. It is the id_token counterpart of [IssueRefreshToken]: the
	// handler states the decision, the OP owns the credential. The
	// wire layer mints only when this is true AND Scope contains
	// "openid"; a false value withholds the token even from an
	// openid-scoped response, which is how a handler that computed
	// "no id_token for this request" (a token exchange whose policy
	// declined one) keeps the act chain and cnf binding it did not
	// build from leaking onto the wire in a bare token. Ignored when
	// [IDToken] is non-empty — an embedder-signed token is returned
	// verbatim.
	//
	// The op-side adapter sets it for every embedder-supplied handler
	// so those keep the documented "openid in scope means id_token"
	// contract of op.CustomGrantResponse.
	IssueIDToken bool

	// IDToken, when non-empty, is treated as embedder-signed and
	// returned verbatim. When empty, [IssueIDToken] and Scope decide
	// whether the wire layer signs a fresh id_token from ExtraClaims
	// merged with the standard claim set.
	IDToken string

	// Subject is the value the wire layer writes into the id_token
	// "sub" claim when [IDToken] is empty and Scope contains "openid".
	// Empty is permitted for delegation-style grants that do not
	// represent an end user (token-exchange impersonation,
	// client_credentials-style flows); the wire layer rejects an
	// openid-scoped response that returns an empty Subject because
	// id_token "sub" is REQUIRED per OIDC Core 1.0 §2.
	Subject string

	// AuthTime is the wall-clock time the subject most recently
	// authenticated; the wire layer threads it onto the issued
	// id_token's auth_time claim. Zero omits the claim.
	AuthTime time.Time

	// Scope is the issued scope set; intersected with
	// Client.Scopes by the dispatcher before issuance.
	Scope []string

	// Audience is the issued audience set; intersected with
	// Client.Resources by the dispatcher before issuance.
	Audience []string

	// ExtraClaims are merged into the id_token the wire layer signs
	// when IDToken is empty. Standard JWT claim names are reserved
	// and rejected by [tokens.SignIDToken].
	ExtraClaims map[string]any

	// GrantID, when set, names the persisted grant the handler's
	// credentials descend from — the one a token-exchange subject_token
	// was issued under. The wire layer issues under it instead of a
	// fresh grant identity, so revoking that grant, or every grant of
	// its subject, reaches these credentials too. The op-side adapter
	// never sets it: an embedder handler's identity is its own.
	GrantID string

	// GrantIssuedAt is when the credential the handler's response
	// descends from was issued under [GrantID]. The wire layer refuses
	// and retires what it issued once a closure of that grant covers it.
	GrantIssuedAt time.Time

	// GrantSubject is the OP-internal subject of the [GrantID] record.
	// The wire layer refuses the response once the user store no longer
	// holds it, as it does every built-in redemption.
	GrantSubject string

	// TokenType is the token_type response member. Empty selects the
	// binding's own value ("DPoP" or "Bearer"); a handler issuing a
	// credential that is not an access token states it here ("N_A", RFC
	// 8693 §2.2.1).
	TokenType string

	// IssuedTokenType is the RFC 8693 issued_token_type response member,
	// omitted when empty. A value other than
	// [IssuedTokenTypeAccessToken] means the response issues a credential
	// for another authorization server, whose Scope and Audience name
	// that server's namespace; see [Response.IssuesAccessToken].
	IssuedTokenType string

	// OnIssued, when non-nil, is called by the wire layer once the
	// response has been issued and is about to be written, never on a
	// path that answers with an error. refreshIssued reports whether a
	// refresh token went out with it. Handlers emit their success-class
	// audit events here so those events agree with the wire outcome.
	OnIssued func(ctx context.Context, refreshIssued bool)
}

// IssuedTokenTypeAccessToken is the RFC 8693 §3 access-token URN.
const IssuedTokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token" //nolint:gosec // URN, not a credential

// IssuesAccessToken reports whether the response issues an access token
// of this OP. It is false only for an [IssuedTokenType] naming another
// token type (the ID-JAG), whose Scope and Audience are another
// authorization server's namespace
// (draft-ietf-oauth-identity-assertion-authz-grant §4.3), so the
// client-registration subset checks do not apply to them.
func (r *Response) IssuesAccessToken() bool {
	return r.IssuedTokenType == "" || r.IssuedTokenType == IssuedTokenTypeAccessToken
}

// DupCap is the hard cap on the number of values the dispatcher
// accepts for any single duplicate-allowed parameter. Mirrors
// op.CustomGrantDupCap; defined here so internal callers do not
// import op.
const DupCap = 32

// BoundAccessToken mirrors op.BoundAccessToken. See the public type
// for the authoritative documentation. The struct lives here so the
// dispatcher and the wire layer can pass it across the internal
// boundary without importing op.
type BoundAccessToken struct {
	// Subject is the value the wire layer writes into the JWT "sub"
	// claim. When empty the wire layer falls back to [Response.Subject],
	// then to the request's SubjectID; when all three are empty the
	// response is rejected with [ErrEmptyBoundSubject].
	Subject string

	// Audience is the value the wire layer writes into the JWT "aud"
	// claim. When empty the wire layer defaults to a single-element
	// slice containing the authenticated client's ID.
	Audience []string

	// TTL is the access-token lifetime. Zero selects the global
	// access-token TTL, a negative or sub-second value is rejected with
	// [ErrUnusableTTL], and a value above the [WithMaxAccessTTL] cap is
	// truncated to it.
	TTL time.Duration

	// NotAfter is the instant the token must have expired by, whatever TTL
	// says: time passes between the handler choosing TTL and the wire layer
	// signing. Zero means no such bound.
	NotAfter time.Time

	// ExtraClaims are merged onto the standard JWT set the wire
	// layer writes. Names that collide with the standard set are
	// rejected by [tokens.SignAccessToken] (the wire layer surfaces
	// the rejection as server_error).
	ExtraClaims map[string]any
}
