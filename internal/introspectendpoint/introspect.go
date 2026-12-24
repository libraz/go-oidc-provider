package introspectendpoint

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/timex"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// response is the wire shape of an introspection response. RFC 7662 §2.2
// lists every member with omitempty semantics: an inactive response
// carries only "active": false, while an active response includes
// whichever members the OP can populate. The struct uses omitempty on
// every optional field so a single shape services both cases.
//
// "username" is intentionally absent: v1.0 does not surface user-facing
// names by default (privacy posture; embedders who want it wrap the
// handler). "token_type" is set on active access-token responses by
// [endpointsupport.TokenType]: "DPoP" for a DPoP-bound token (RFC 9449
// §6.2), "Bearer" otherwise. Refresh-token responses omit it: RFC 7662 §2.2
// defines the member as the RFC 6749 §5.1 access-token type.
type response struct {
	Active    bool              `json:"active"`
	Scope     string            `json:"scope,omitempty"`
	ClientID  string            `json:"client_id,omitempty"`
	TokenType string            `json:"token_type,omitempty"`
	Exp       int64             `json:"exp,omitempty"`
	Iat       int64             `json:"iat,omitempty"`
	Nbf       int64             `json:"nbf,omitempty"`
	Sub       string            `json:"sub,omitempty"`
	Aud       []string          `json:"aud,omitempty"`
	Iss       string            `json:"iss,omitempty"`
	JTI       string            `json:"jti,omitempty"`
	Cnf       map[string]string `json:"cnf,omitempty"`
	AuthTime  int64             `json:"auth_time,omitempty"`
	ACR       string            `json:"acr,omitempty"`
	AMR       []string          `json:"amr,omitempty"`

	// AuthorizationDetails echoes the RFC 9396 authorization_details the
	// token's grant was issued with (RFC 9396 §9). Populated for tokens
	// that descend from a grant carrying details; nil otherwise.
	AuthorizationDetails []map[string]any `json:"authorization_details,omitempty"`
}

// mayIntrospectForResource reports whether the authenticated client is
// registered as an introspection client for at least one of the
// resources the token is addressed to.
//
// This is what makes RFC 7662's canonical deployment possible — a
// resource server introspecting the tokens its callers present, which
// were issued to those callers and not to it. The permission is scoped
// to the audience deliberately: a listed client can read only tokens
// meant for the resource it speaks for, so registering an API gateway
// never turns into blanket visibility over every client's tokens.
//
// A nil [Deps.IntrospectionDelegates] answers false for everything,
// which is the same-client-only posture a deployment gets by not
// naming any introspection client.
func (d Deps) mayIntrospectForResource(authenticatedClientID string, audience []string) bool {
	if len(d.IntrospectionDelegates) == 0 || authenticatedClientID == "" {
		return false
	}
	allowed := d.IntrospectionDelegates[authenticatedClientID]
	if len(allowed) == 0 {
		return false
	}
	for _, aud := range audience {
		if _, ok := allowed[aud]; ok {
			return true
		}
	}
	return false
}

// audienceList lifts an opaque record's single-valued Audience onto the
// slice shape [Deps.mayIntrospectForResource] takes, so the two token
// formats are compared against the delegation map identically. An empty
// audience yields a nil slice and therefore never matches.
func audienceList(audience string) []string {
	if audience == "" {
		return nil
	}
	return []string{audience}
}

// inactive is the canonical "active": false response. RFC 7662 §2.2
// requires that an inactive response carry ONLY the "active" member;
// the helper makes the rule explicit at every call site.
func inactive() response { return response{Active: false} }

// resolveToken dispatches to the JWT or opaque branch based on the
// token's structural shape and the supplied hint. The function never
// surfaces an error: every failure path collapses onto [inactive] so
// the caller can write a uniform 200 response per RFC 7662 §2.2.
//
// The hint dictates which branch tries first; both branches still run
// on miss because RFC 7662 §2.1 says the server MUST extend its search
// across all supported token types when the hint does not locate a
// record.
func resolveToken(
	ctx context.Context,
	deps Deps,
	verifier *tokens.AccessTokenVerifier,
	caller *store.Client,
	token, hint string,
) response {
	// No token of this OP is such a value, and not every store can look it up.
	if !identifier.Text(token) {
		return inactive()
	}
	// The JWT branch only makes sense when the token actually looks
	// like a JWS; a non-JWT-shaped token would always miss there, so
	// short-circuit to opaque immediately to avoid pointless verifier
	// work (and the spurious "malformed JWT" log entries it would
	// emit).
	jwtShaped := endpointsupport.LooksLikeJWT(token)
	for _, branch := range branchOrder(hint, jwtShaped) {
		if got, ok := branch(ctx, deps, verifier, caller, token); ok {
			return got
		}
	}
	return inactive()
}

// branchFn is the resolver shape shared by [resolveJWT] / [resolveOpaque].
// Returning the canonical [resolveToken] signature lets [branchOrder]
// emit a slice the dispatcher can iterate without a per-hint switch
// inside [resolveToken] itself.
type branchFn func(
	ctx context.Context,
	deps Deps,
	verifier *tokens.AccessTokenVerifier,
	caller *store.Client,
	token string,
) (response, bool)

// branchOrder returns the resolver branches to try, in the order
// dictated by token_type_hint and the JWT-shape probe.
func branchOrder(hint string, jwtShaped bool) []branchFn {
	opaque := func(ctx context.Context, deps Deps, _ *tokens.AccessTokenVerifier, c *store.Client, t string) (response, bool) {
		return resolveOpaque(ctx, deps, c, t)
	}
	return endpointsupport.OrderTokenBranches[branchFn](hint == endpointsupport.HintRefreshToken, jwtShaped, resolveJWT, opaque)
}

// resolveJWT verifies token as a JWT-formatted access token and
// projects its claims onto the introspection response. The bool return
// reports success: false means the verifier rejected the token (or
// same-client-only failed) and the caller MUST fall through.
func resolveJWT(ctx context.Context, deps Deps, verifier *tokens.AccessTokenVerifier, caller *store.Client, token string) (response, bool) {
	authenticatedClientID := caller.ID
	claims, _, err := verifier.Verify(ctx, token)
	if err != nil {
		return response{}, false
	}
	if claims.ClientID != authenticatedClientID &&
		!deps.mayIntrospectForResource(authenticatedClientID, claims.Audience) {
		// Same-client-only unless the caller is a registered
		// introspection client for a resource this token is addressed
		// to. RFC 7662 §2.2 leaves cross-client introspection to the
		// OP's discretion; the default stays the most conservative
		// reading and returns inactive without leaking why.
		return response{}, false
	}
	if revoked, ok := isJWTAccessTokenRevoked(ctx, deps, authenticatedClientID, claims); !ok || revoked {
		return response{}, false
	}
	return projectAccessTokenClaims(claims, deps.Issuer), true
}

// isJWTAccessTokenRevoked dispatches the revoked-state check by
// [Deps.RevocationStrategy]. The bool return is `revoked`; the second
// bool reports whether the lookup succeeded. A failed lookup ((false,
// false)) collapses onto {"active": false} per RFC 7662 §2.2 — the
// introspection endpoint never exposes a 5xx for a credential check —
// but the fault still reaches the audit stream via [emitLookupFault],
// the same as the opaque / refresh-token lookups below.
func isJWTAccessTokenRevoked(
	ctx context.Context,
	deps Deps,
	authenticatedClientID string,
	claims *tokens.AccessTokenClaims,
) (revoked, ok bool) {
	return revocation.JWTAccessTokenRevoked(ctx, revocation.JWTRevocationOpts{
		AccessTokens:       deps.AccessTokens,
		GrantRevocations:   deps.GrantRevocations,
		Clients:            deps.Clients,
		RevocationStrategy: deps.RevocationStrategy,
		OnStoreFault: func(err error) {
			emitLookupFault(ctx, deps, "access token revocation state", auditevent.StageAccessTokenCheck, authenticatedClientID, err)
		},
	}, claims)
}

// projectAccessTokenClaims builds an active introspection response
// from a verified [tokens.AccessTokenClaims]. Only fields the JWT
// actually carries are populated; absent claims stay zero-valued and
// are dropped by omitempty on the wire.
func projectAccessTokenClaims(c *tokens.AccessTokenClaims, issuer string) response {
	out := response{
		Active:    true,
		ClientID:  c.ClientID,
		TokenType: endpointsupport.TokenType(c.Confirmation),
		Exp:       c.ExpiresAt,
		Iat:       c.IssuedAt,
		Sub:       c.Subject,
		Iss:       c.Issuer,
		JTI:       c.JTI,
		AuthTime:  c.AuthTime,
		ACR:       c.ACR,
	}
	if len(c.Scope) > 0 {
		out.Scope = oidcscope.Join(c.Scope)
	}
	if len(c.Audience) > 0 {
		out.Aud = append([]string(nil), c.Audience...)
	}
	if len(c.AMR) > 0 {
		out.AMR = append([]string(nil), c.AMR...)
	}
	if len(c.Confirmation) > 0 {
		out.Cnf = maps.Clone(c.Confirmation)
	}
	out.AuthorizationDetails = authorizationdetails.ForAudience(c.AuthorizationDetails, c.Audience, issuer)
	return out
}

// resolveOpaque looks token up as either an opaque access token or a
// refresh token in the configured stores and projects a live record
// onto the introspection response. The bool return reports success;
// false means neither store had a live record (not found, revoked /
// consumed, expired, cross-client, or store fault) and the caller
// MUST fall through.
//
// The opaque-access-token substore is consulted first. The two stores
// have disjoint id spaces (opaque ATs descend from a [Grant] minted at
// /token, refresh tokens are rotated via /token); a presented bearer
// resolves to at most one of them in practice, but the AT-first order
// keeps the wire response lined up with the format the token endpoint
// most recently issued.
//
// A nil substore disables the corresponding branch. With both nil the
// opaque path short-circuits and the caller's final inactive() fallback
// takes over.
func resolveOpaque(ctx context.Context, deps Deps, caller *store.Client, token string) (response, bool) {
	authenticatedClientID := caller.ID
	if deps.OpaqueAccessTokens != nil {
		if got, ok := resolveOpaqueAccessToken(ctx, deps, authenticatedClientID, token); ok {
			return got, true
		}
	}
	if deps.RefreshTokens == nil {
		return response{}, false
	}
	rec, err := deps.RefreshTokens.Find(ctx, token)
	if err != nil {
		// ErrNotFound and any other store error collapse onto
		// inactive: RFC 7662 §2.2 forbids leaking which sub-class
		// produced the rejection. The audit stream is not the wire, so
		// a fault is still reported there — see emitLookupFault.
		emitLookupFault(ctx, deps, "refresh token", auditevent.StageRefreshTokenLookup, authenticatedClientID, err)
		return response{}, false
	}
	if rec == nil {
		return response{}, false
	}
	if rec.ConsumedAt != nil {
		return response{}, false
	}
	now := deps.now().UTC()
	if timex.Expired(rec.ExpiresAt, now) {
		return response{}, false
	}
	if rec.ClientID != authenticatedClientID {
		// Same-client-only: a refresh token issued to another client
		// is inactive from this client's point of view.
		return response{}, false
	}
	scope, ok := refreshableScope(deps, caller, rec.Scope)
	if !ok || !refreshTokenRedeemable(ctx, deps, rec) {
		return response{}, false
	}
	publicSubject, ok := refreshTokenSubject(ctx, deps, caller, rec)
	if !ok {
		return response{}, false
	}
	out := projectRefreshToken(rec, scope, publicSubject, deps.Issuer)
	var g *store.Grant
	if rec.Origin != store.RefreshOriginCustomGrant {
		if g, err = findGrant(ctx, deps, rec.GrantID); err != nil {
			emitLookupFault(ctx, deps, "grant", auditevent.StageGrantLookup, authenticatedClientID, err)
			return response{}, false
		}
	}
	out.AuthorizationDetails = tokens.ResolveAuthorization(
		tokens.Authorization{AuthorizationDetails: rec.AuthorizationDetails},
		rec.AuthorizationRecorded, g, rec.ClientID,
	).AuthorizationDetails
	return out, true
}

// resolveOpaqueAccessToken looks token up in the opaque-access-token
// substore and projects a live record onto the introspection
// response. The bool return reports success; false means the lookup
// missed, the record was revoked / expired, its client is gone,
// another client owns it, or the subject could not be projected, and
// the caller MUST fall through to the refresh-token branch.
//
// Liveness and the public subject come from
// [tokens.ResolveOpaqueAccessToken], the resolver /userinfo and token
// exchange share. Every miss path returns the zero response so the
// caller cannot observe which sub-class produced the rejection — RFC
// 7662 §2.2 requires the wire shape for "inactive" to be uniform
// regardless of the underlying cause.
func resolveOpaqueAccessToken(ctx context.Context, deps Deps, authenticatedClientID, token string) (response, bool) {
	view, err := tokens.ResolveOpaqueAccessToken(ctx, tokens.OpaqueAccessTokenLookup{
		Store:            deps.OpaqueAccessTokens,
		Clients:          deps.Clients,
		SubjectProjector: deps.SubjectProjector,
		Grants:           deps.Grants,
	}, token, deps.now().UTC())
	if err != nil {
		switch {
		case !tokens.OpaqueAccessTokenFault(err):
		case errors.Is(err, tokens.ErrOpaqueAccessTokenSubject):
			holdLookupFault(deps, auditevent.StageSubjectProject, authenticatedClientID, err)
		default:
			// RFC 7662 §2.2 constrains the wire, so the resource server
			// must not be able to tell a fault from a miss. It says
			// nothing about the audit stream, and an operator who cannot
			// tell a token that does not exist from a token store that
			// stopped answering reads a flood of "inactive" as a client
			// problem.
			emitLookupFault(ctx, deps, "opaque access token", auditevent.StageAccessTokenCheck, authenticatedClientID, err)
		}
		return response{}, false
	}
	rec := view.Record
	if rec.ClientID != authenticatedClientID &&
		!deps.mayIntrospectForResource(authenticatedClientID, audienceList(rec.Audience)) {
		// Same-client-only unless the caller is a registered
		// introspection client for the resource this token names.
		return response{}, false
	}
	g, err := findGrant(ctx, deps, rec.GrantID)
	if err != nil {
		emitLookupFault(ctx, deps, "grant", auditevent.StageGrantLookup, authenticatedClientID, err)
		return response{}, false
	}
	out := projectOpaqueAccessToken(view, deps.Issuer)
	granted := tokens.ResolveAuthorization(
		tokens.Authorization{AuthorizationDetails: rec.AuthorizationDetails},
		rec.AuthorizationRecorded, g, rec.ClientID,
	).AuthorizationDetails
	out.AuthorizationDetails = authorizationdetails.ForAudience(granted, audienceList(rec.Audience), deps.Issuer)
	return out, true
}

// findGrant reads the grant a token descends from, for the RFC 9396 §9
// authorization_details echo. A nil store, an empty grantID, or a grant the
// store does not hold yields nil; any other lookup failure is returned, so
// the echo is never projected from a grant that could not be read.
func findGrant(ctx context.Context, deps Deps, grantID string) (*store.Grant, error) {
	return tokens.FindGrant(ctx, deps.Grants, grantID)
}

// refreshTokenRedeemable reports whether the token endpoint would still issue
// for the chain of rec: the offline policy allows it, its grant is open to
// issuance and still recorded, and the user store holds its subject. It asks
// through the token endpoint's own helpers. A store that cannot answer is a
// reported fault, and the token is not called active.
func refreshTokenRedeemable(ctx context.Context, deps Deps, rec *store.RefreshToken) bool {
	if !revocation.OfflineAccessAllows(deps.StrictOfflineAccess, rec.Scope, rec.Origin) {
		return false
	}
	closed, err := revocation.GrantClosedToIssuance(ctx, deps.GrantRevocations, rec.GrantID, rec.CreatedAt)
	if err != nil {
		emitLookupFault(ctx, deps, "grant revocation", auditevent.StageGrantClosureCheck, rec.ClientID, err)
		return false
	}
	if closed {
		return false
	}
	gone, err := revocation.GrantRecordGone(ctx, deps.Grants, rec.Origin, rec.GrantID)
	if err != nil {
		emitLookupFault(ctx, deps, "grant", auditevent.StageGrantLookup, rec.ClientID, err)
		return false
	}
	if gone {
		return false
	}
	subject, known, err := revocation.ChainSubject(ctx, deps.Grants, rec.Origin, rec.Subject, rec.GrantID)
	if err != nil {
		emitLookupFault(ctx, deps, "grant", auditevent.StageGrantLookup, rec.ClientID, err)
		return false
	}
	if !known {
		return true
	}
	_, err = revocation.LiveSubject(ctx, deps.UserStore, subject)
	if err != nil && !errors.Is(err, revocation.ErrSubjectDeprovisioned) {
		emitLookupFault(ctx, deps, "user", auditevent.StageUserLookup, rec.ClientID, err)
	}
	return err == nil
}

// refreshableScope returns what is left of scope for client, by the rules the
// token endpoint holds a refresh to: the client's registration and the
// allowlist of each scope. A refresh may ask for that part alone, so the token
// is alive with it; with nothing left every refresh is refused, and ok is false.
func refreshableScope(deps Deps, client *store.Client, scope []string) (left []string, ok bool) {
	left = slices.DeleteFunc(oidcscope.Grantable(scope), func(s string) bool {
		return !slices.Contains(client.Scopes, s) || !deps.Scopes.Allows(s, client.ID)
	})
	return left, len(left) > 0
}

// refreshTokenSubject returns the wire "sub" for a refresh-token record of
// client: the one a refresh would yield. ok is false when that is no longer the
// "sub" the chain was issued with, which the token endpoint refuses, and when
// the subject cannot be projected.
func refreshTokenSubject(ctx context.Context, deps Deps, client *store.Client, rec *store.RefreshToken) (subject string, ok bool) {
	subject, kept, err := revocation.ChainPublicSubject(rec, func() (string, error) {
		return projectIntrospectionSubject(ctx, deps, rec.Subject, client)
	})
	if err != nil {
		holdLookupFault(deps, auditevent.StageSubjectProject, client.ID, err)
		return "", false
	}
	return subject, kept
}

// projectIntrospectionSubject converts the OP-internal raw subject on a
// refresh-token record into the value client sees. Without a SubjectProjector
// (the OP is not configured for pairwise) the two are the same.
func projectIntrospectionSubject(ctx context.Context, deps Deps, rawSubject string, client *store.Client) (string, error) {
	if deps.SubjectProjector == nil {
		return rawSubject, nil
	}
	projected, err := deps.SubjectProjector(ctx, rawSubject, client)
	if err != nil {
		return "", err
	}
	if projected == "" {
		return "", errSubjectNotProjected
	}
	return projected, nil
}

// errSubjectNotProjected marks a pairwise projection that returned no subject.
var errSubjectNotProjected = errors.New("introspection: subject not projected")

// projectOpaqueAccessToken builds an active introspection response
// from a live opaque-access-token record. Fields the record does not
// carry stay zero-valued and are dropped by omitempty on the wire.
// The "sub" is the view's per-client public subject, so it matches what the JWT access-token branch would
// emit for the same chain (RFC 9068 §3 / OIDC Core §8.1). issuer is
// carried for the same reason: a resource server validating "iss"
// must not start failing because the deployment switched the access
// token format.
//
// "jti" stays absent on this branch, and that asymmetry is deliberate
// rather than an oversight. The only identifier an opaque record
// holds is [store.OpaqueAccessToken.ID], which IS the credential
// handed to the client; publishing it as "jti" would echo a bearer
// token back into a response body that routinely lands in resource
// server logs.
func projectOpaqueAccessToken(view *tokens.OpaqueAccessTokenView, issuer string) response {
	rec, cnf := view.Record, view.Confirmation()
	out := response{
		Active:    true,
		ClientID:  rec.ClientID,
		TokenType: endpointsupport.TokenType(cnf),
		Sub:       view.Subject,
		Iss:       issuer,
		ACR:       rec.ACR,
		Exp:       rec.ExpiresAt.Unix(),
	}
	if !rec.IssuedAt.IsZero() {
		out.Iat = rec.IssuedAt.Unix()
	}
	if !rec.AuthTime.IsZero() {
		out.AuthTime = rec.AuthTime.Unix()
	}
	if len(rec.Scope) > 0 {
		out.Scope = oidcscope.Join(oidcscope.Grantable(rec.Scope))
	}
	if rec.Audience != "" {
		out.Aud = []string{rec.Audience}
	}
	if len(rec.AMR) > 0 {
		out.AMR = append([]string(nil), rec.AMR...)
	}
	if cnf != nil {
		out.Cnf = cnf
	}
	return out
}

// projectRefreshToken builds an active introspection response from a
// live refresh-token record. "iat" mirrors the record's CreatedAt and
// "exp" mirrors ExpiresAt; the response carries cnf when the token
// chain is sender-constrained. publicSubject is the per-client pairwise
// value resolved by [projectIntrospectionSubject], so the "sub" on the
// wire matches the JWT access-token branch (RFC 9068 §3 / OIDC §8.1);
// issuer is carried for the same reason. "jti" is omitted here on the
// same grounds as [projectOpaqueAccessToken].
func projectRefreshToken(rec *store.RefreshToken, scope []string, publicSubject, issuer string) response {
	out := response{
		Active:   true,
		Scope:    oidcscope.Join(scope),
		ClientID: rec.ClientID,
		Sub:      publicSubject,
		Iss:      issuer,
		Exp:      rec.ExpiresAt.Unix(),
	}
	if !rec.CreatedAt.IsZero() {
		out.Iat = rec.CreatedAt.Unix()
	}
	if cnf := refreshTokenCnf(rec); cnf != nil {
		out.Cnf = cnf
	}
	return out
}

// refreshTokenCnf returns the cnf map for a refresh-token record, or
// nil when the chain is bearer (neither DPoP nor mTLS bound). Both
// fields are projected when set; the wire format treats them as
// independent (RFC 9449 §6.1, RFC 8705 §3.1) even though v1.0 only
// uses one method per chain in practice.
func refreshTokenCnf(rec *store.RefreshToken) map[string]string {
	if rec.DPoPJKT == "" && rec.MTLSCertThumbprint == "" {
		return nil
	}
	cnf := make(map[string]string, 2)
	if rec.DPoPJKT != "" {
		cnf[tokens.CnfJKT] = rec.DPoPJKT
	}
	if rec.MTLSCertThumbprint != "" {
		cnf[tokens.CnfX5tS256] = rec.MTLSCertThumbprint
	}
	return cnf
}

// emitLookupFault reports a token lookup that could not be answered,
// as distinct from one answered "no such record".
//
// The wire cannot carry the difference: RFC 7662 §2.2 requires the
// inactive response to be uniform, and an introspection endpoint that
// leaked which sub-class produced a rejection would be an existence
// oracle for tokens. The audit stream is under no such constraint, and
// the two readings call for opposite operator responses — a rise in
// genuine misses is a client integrating badly, a rise in faults is
// storage failing. Collapsing them on the stream as well leaves nothing
// to tell the operator which is happening.
//
// A clean miss emits nothing: every rejected token would otherwise
// raise an event, and the signal that matters would be buried in it.
func emitLookupFault(ctx context.Context, deps Deps, what string, stage auditevent.FailureStage, clientID string, err error) {
	holdLookupFault(deps, stage, clientID, audit.Logged(err, audit.LevelError))
	if errors.Is(err, store.ErrNotFound) || endpointsupport.CallerLeft(ctx, err) {
		return
	}
	extras := auditevent.FailureExtras(stage, true)
	extras["reason"] = "store_unavailable"
	deps.auditEmitter().Emit(ctx, audit.Event{
		Name:     auditIntrospectionError,
		Level:    audit.LevelError,
		Message:  "introspection " + what + " lookup failed; the response is inactive but the token was not judged",
		ClientID: clientID,
		Extras:   extras,
		Cause:    err,
	})
}

// holdLookupFault keeps a fault that may decide the answer, for the
// endpoint.server_error event of the request.
func holdLookupFault(deps Deps, stage auditevent.FailureStage, clientID string, err error) {
	deps.lookupFault.Hold(endpointsupport.ServerFault{
		Endpoint: auditevent.EndpointIntrospection, Stage: stage, ClientID: clientID, Err: err,
	})
}

// writeResponse marshals body and writes it with the cache-control and
// content-type headers RFC 7662 §2.2 / §4 owe every successful
// response. The status is always 200 — even for inactive — because the
// inactive fallback is structurally identical to a "valid but
// expired" response and RFC 7662 §2.2 forbids distinguishing the two
// at the HTTP layer.
func writeResponse(w http.ResponseWriter, body response) {
	httpx.StampNoStore(w)
	_ = httpx.WriteJSON(w, http.StatusOK, body)
}
