package tokenexchange

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/internal/revocation"

	"github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/internal/resourceindicator"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// lookupResult bundles the resolved view together with a non-fatal
// classification of how the token verified. The handler uses [reason]
// to pick the right audit event (external issuer vs revoked vs unknown
// vs malformed).
type lookupResult struct {
	view   TokenView
	reason string
}

// errExternalIssuer signals the caller's iss did not match the OP's
// own issuer URL. Callers translate the value into an audit event
// (subject_token_external / actor_token_external) before surfacing
// invalid_grant.
var errExternalIssuer = errors.New("tokenexchange: token issued by an external issuer")

// errTokenInvalid signals the token failed verification (revoked,
// expired, unknown, malformed, signature mismatch, type mismatch).
// Callers emit token_exchange.subject_token_invalid before surfacing
// invalid_grant.
var errTokenInvalid = errors.New("tokenexchange: token failed verification")

// errTokenNotJudged signals a failure inside the OP that left open whether
// the token is good.
var errTokenNotJudged = errors.New("tokenexchange: token could not be judged")

var errIDTokenExpired = errors.New("tokenexchange: id_token expired")

// lookupToken resolves a subject_token or actor_token presented as
// raw bytes plus the URN naming its type. Whatever the type, the token is
// refused from its expiry on; the access-token verifier alone would still
// accept it for the leeway other endpoints grant.
func (h *Handler) lookupToken(ctx context.Context, raw, urn string) (lookupResult, error) {
	result, err := h.lookupByType(ctx, raw, urn)
	if err == nil && timex.Expired(result.view.ExpiresAt, h.now()) {
		return lookupResult{reason: reasonExpired}, fmt.Errorf("%w: expired", errTokenInvalid)
	}
	if err == nil && !identifier.Acceptable(result.view.Subject) {
		return lookupResult{reason: reasonSubjectUnusable}, fmt.Errorf("%w: unusable subject", errTokenInvalid)
	}
	return result, err
}

// lookupByType dispatches to the verifier for urn.
func (h *Handler) lookupByType(ctx context.Context, raw, urn string) (lookupResult, error) {
	switch urn {
	case TokenTypeAccessToken:
		return h.lookupAccessToken(ctx, raw)
	case TokenTypeJWT:
		return h.lookupJWT(ctx, raw, TokenTypeJWT)
	case TokenTypeIDToken:
		return h.lookupIDToken(ctx, raw)
	default:
		return lookupResult{}, fmt.Errorf("%w: unknown token-type urn", errTokenInvalid)
	}
}

// lookupAccessToken handles the urn:ietf:params:oauth:token-type:access_token
// path. The library issues access tokens in either JWT-shape (RFC 9068)
// or opaque-shape; we try the JWT path first and fall back to the
// opaque store when the value does not parse as a JWS.
func (h *Handler) lookupAccessToken(ctx context.Context, raw string) (lookupResult, error) {
	if endpointsupport.LooksLikeJWT(raw) {
		return h.lookupJWT(ctx, raw, TokenTypeAccessToken)
	}
	return h.lookupOpaqueAccessToken(ctx, raw)
}

// lookupJWT verifies a JWT-shaped token against the OP keyset.
func (h *Handler) lookupJWT(ctx context.Context, raw, urn string) (lookupResult, error) {
	verifier := endpointsupport.NewAccessTokenVerifier(h.keys, h.issuer, h.clock, h.leeway, h.revocationStrategy)
	claims, _, err := verifier.Verify(ctx, raw)
	if err != nil {
		if errors.Is(err, tokens.ErrAccessTokenIssuerMismatch) {
			return lookupResult{reason: "issuer_mismatch"}, errExternalIssuer
		}
		return lookupResult{reason: classifyVerifyErr(err)}, fmt.Errorf("%w: %w", errTokenInvalid, err)
	}
	// Defence-in-depth: reject revoked JWT ATs even if the JWS itself
	// verifies. This follows the same strategy dispatcher as userinfo
	// and introspection, so grant tombstones close the token-exchange
	// bypass as well as per-JTI registry rows.
	var fault error
	if revoked, ok := revocation.JWTAccessTokenRevoked(ctx, revocation.JWTRevocationOpts{
		AccessTokens:       h.accessTokens,
		GrantRevocations:   h.grantRevocations,
		Clients:            h.clients,
		RevocationStrategy: h.revocationStrategy,
		OnStoreFault:       func(err error) { fault = err },
	}, claims); !ok {
		return lookupResult{reason: reasonRegistryError}, fmt.Errorf("%w: registry lookup failed: %w", errTokenNotJudged, fault)
	} else if revoked {
		return lookupResult{reason: "revoked"}, errTokenInvalid
	}
	act, err := extractAct(raw)
	if err != nil {
		return lookupResult{reason: reasonMalformed}, fmt.Errorf("%w: %w", errTokenInvalid, err)
	}
	return lookupResult{
		view: TokenView{
			Type:          urn,
			ClientID:      claims.ClientID,
			Subject:       claims.Subject,
			Scope:         append([]string(nil), claims.Scope...),
			Audience:      normaliseAudience(claims.Audience),
			ExpiresAt:     time.Unix(claims.ExpiresAt, 0).UTC(),
			IssuedAt:      time.Unix(claims.IssuedAt, 0).UTC(),
			Confirmation:  confirmationFromCnf(claims.Confirmation),
			Act:           act,
			ActChainDepth: depthOfAct(act),
			AuthTime:      tokens.TimeFromUnix(claims.AuthTime),
			GrantID:       claims.GrantID,
		},
	}, nil
}

// lookupIDToken verifies a JWT-shaped id_token signed by the OP. The
// id_token's typ header is "JWT" (not at+jwt) so the access-token
// verifier rejects it; we therefore parse + verify by hand against
// the same keyset.
func (h *Handler) lookupIDToken(ctx context.Context, raw string) (lookupResult, error) {
	jws, _, err := jose.ParseSigned(raw)
	if err != nil {
		return lookupResult{reason: reasonMalformed}, fmt.Errorf("%w: parse: %w", errTokenInvalid, err)
	}
	if len(jws.Signatures) == 0 {
		return lookupResult{reason: reasonMalformed}, fmt.Errorf("%w: no signature", errTokenInvalid)
	}
	typ, typOK := jws.Signatures[0].Protected.ExtraHeaders["typ"].(string)
	if !typOK || !jose.IsTypJWT(typ) {
		return lookupResult{reason: "typ_mismatch"}, fmt.Errorf("%w: id_token typ header is not JWT", errTokenInvalid)
	}
	kid := jws.Signatures[0].Header.KeyID
	if kid == "" {
		return lookupResult{reason: "no_kid"}, fmt.Errorf("%w: kid missing", errTokenInvalid)
	}
	entry, ok := h.keys.Find(ctx, kid)
	if !ok {
		return lookupResult{reason: "unknown_kid"}, fmt.Errorf("%w: kid not in keyset", errTokenInvalid)
	}
	// Each key verifies under exactly one alg (RFC 8725 §3.1); the reason
	// matches the access-token path, which reports this as a signature failure.
	if !entry.AcceptsAlg(jws.Signatures[0].Header.Algorithm) {
		return lookupResult{reason: "signature"}, fmt.Errorf("%w: alg is not the key's alg", errTokenInvalid)
	}
	payload, err := jws.Verify(entry.Signer.Public())
	if err != nil {
		return lookupResult{reason: "signature"}, fmt.Errorf("%w: verify: %w", errTokenInvalid, err)
	}
	idClaims, aud, reason, err := decodeAndValidateIDTokenClaims(payload, h.now(), h.leeway)
	if err != nil {
		return lookupResult{reason: reason}, fmt.Errorf("%w: %w", errTokenInvalid, err)
	}
	if h.issuer != "" && idClaims.Issuer != h.issuer {
		return lookupResult{reason: "issuer_mismatch"}, errExternalIssuer
	}
	aud = normaliseAudience(aud)
	clientID := idTokenClientID(idClaims, aud)
	if clientID == "" {
		return lookupResult{reason: reasonMissingClaim}, fmt.Errorf("%w: id_token names no client", errTokenInvalid)
	}
	grant, reason, err := h.idTokenGrant(ctx, idClaims.Subject, clientID)
	if err != nil {
		return lookupResult{reason: reason}, err
	}
	act := idClaims.Act
	return lookupResult{
		view: TokenView{
			Type:          TokenTypeIDToken,
			ClientID:      clientID,
			Subject:       idClaims.Subject,
			Scope:         append([]string(nil), grant.Scope...),
			Audience:      aud,
			ExpiresAt:     idClaims.expiresAt.Truncate(time.Second),
			IssuedAt:      idClaims.issuedAt.Truncate(time.Second),
			Confirmation:  confirmationFromCnf(idClaims.Confirmation),
			Act:           act,
			ActChainDepth: depthOfAct(act),
			AuthTime:      tokens.TimeFromUnix(idClaims.AuthTime),
			GrantID:       grant.ID,
		},
	}, nil
}

// idTokenClientID resolves the client an id_token was issued to.
// "azp" is authoritative when present — OIDC Core 1.0 §2 requires it
// whenever the audience is not single-valued — and a single-valued
// "aud" names the client directly. An empty result means the token
// identifies no client, which leaves the consent lookup unaddressable.
func idTokenClientID(claims idTokenClaims, aud []string) string {
	if claims.AuthorizedParty != "" {
		return claims.AuthorizedParty
	}
	if claims.ClientID != "" {
		return claims.ClientID
	}
	if len(aud) == 1 {
		return aud[0]
	}
	return ""
}

// idTokenGrant resolves the consent record an id_token subject_token is
// bounded by, returning the audit reason alongside the error on the
// failure paths. Its scope bounds the exchange and its ID is the
// token's grant lineage.
//
// An id_token carries no scope claim: OIDC Core 1.0 §2 defines none and
// this OP emits none, so there is nothing on the token itself to bound
// the exchange with. The authoritative bound is the persisted consent
// the id_token was issued under, addressed by the (subject, client)
// pair the token names. Reading a scope claim off the token instead
// would leave every exchange of an OP-issued id_token unbounded, and
// would keep the token exchangeable after the user withdrew the consent
// behind it.
//
// Revocation therefore rides on the store contract rather than on a
// second lookup: [store.GrantStore.FindBySubjectClient] MUST NOT return
// a revoked grant, so withdrawn consent surfaces as
// [store.ErrNotFound] and the exchange is refused for the whole
// remaining lifetime of the id_token.
//
// The lookup addresses the grant by the id_token's "sub", which is the
// per-client public subject. A client enrolled for pairwise subjects
// (OIDC Core 1.0 §8.1) presents a projected "sub" while its grant
// record keeps the OP-internal raw subject, so no grant matches and the
// exchange is refused. That is the fail-closed direction: the
// alternative would be exchanging a token whose rights the OP cannot
// establish.
func (h *Handler) idTokenGrant(ctx context.Context, subject, clientID string) (*store.Grant, string, error) {
	if h.grants == nil {
		return nil, "no_grant_store", fmt.Errorf("%w: grant store unavailable", errTokenInvalid)
	}
	grant, err := lookup.Exact(ctx, subject, func(ctx context.Context, subject string) (*store.Grant, error) {
		g, err := h.grants.FindBySubjectClient(ctx, subject, clientID)
		if err == nil && g != nil && g.ClientID != clientID {
			return nil, store.ErrNotFound
		}
		return g, err
	}, func(g *store.Grant) string { return g.Subject })
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, "grant_not_found", errTokenInvalid
		}
		return nil, reasonStoreError, fmt.Errorf("%w: grant store: %w", errTokenNotJudged, err)
	}
	return grant, "", nil
}

// lookupOpaqueAccessToken resolves an opaque AT against the configured
// substore. A nil substore means opaque tokens are not in use; the
// caller surfaces the value as invalid_grant. Liveness, the live
// client check, the public subject and both cnf members come from
// [tokens.ResolveOpaqueAccessToken], the resolver /introspect and
// /userinfo share, so the exchanged token names the same "sub" a JWT
// subject_token for the same grant would.
func (h *Handler) lookupOpaqueAccessToken(ctx context.Context, raw string) (lookupResult, error) {
	if h.opaqueAccessTokens == nil {
		return lookupResult{reason: "no_substore"}, fmt.Errorf("%w: opaque substore unavailable", errTokenInvalid)
	}
	view, err := tokens.ResolveOpaqueAccessToken(ctx, tokens.OpaqueAccessTokenLookup{
		Store:            h.opaqueAccessTokens,
		Clients:          h.clients,
		SubjectProjector: h.subjectProjector,
		Grants:           h.grants,
	}, raw, h.now())
	if tokens.OpaqueAccessTokenFault(err) {
		return lookupResult{reason: classifyOpaqueErr(err)}, fmt.Errorf("%w: %w", errTokenNotJudged, err)
	}
	if err != nil {
		return lookupResult{reason: classifyOpaqueErr(err)}, fmt.Errorf("%w: %w", errTokenInvalid, err)
	}
	rec := view.Record
	var aud []string
	if rec.Audience != "" {
		aud = []string{resourceindicator.NormalizeLabel(rec.Audience)}
	}
	return lookupResult{
		view: TokenView{
			Type:         TokenTypeAccessToken,
			ClientID:     rec.ClientID,
			Subject:      view.Subject,
			Scope:        append([]string(nil), rec.Scope...),
			Audience:     aud,
			ExpiresAt:    rec.ExpiresAt,
			IssuedAt:     rec.IssuedAt,
			Confirmation: confirmationFromCnf(view.Confirmation()),
			AuthTime:     rec.AuthTime,
			GrantID:      rec.GrantID,
		},
	}, nil
}

// classifyOpaqueErr maps a [tokens.ResolveOpaqueAccessToken] error
// onto a short audit reason string.
func classifyOpaqueErr(err error) string {
	switch {
	case errors.Is(err, tokens.ErrOpaqueAccessTokenUnknown):
		return "unknown"
	case errors.Is(err, tokens.ErrOpaqueAccessTokenRevoked):
		return "revoked"
	case errors.Is(err, tokens.ErrOpaqueAccessTokenExpired):
		return reasonExpired
	case errors.Is(err, tokens.ErrOpaqueAccessTokenClientGone):
		return "client_deleted"
	case errors.Is(err, tokens.ErrOpaqueAccessTokenSubject):
		return "subject_projection"
	default:
		return reasonStoreError
	}
}

// classifyVerifyErr maps a tokens.AccessTokenVerifier error onto a
// short audit reason string.
func classifyVerifyErr(err error) string {
	switch {
	case errors.Is(err, tokens.ErrAccessTokenExpired):
		return reasonExpired
	case errors.Is(err, tokens.ErrAccessTokenSignature):
		return "signature"
	case errors.Is(err, tokens.ErrAccessTokenMalformed):
		return reasonMalformed
	case errors.Is(err, tokens.ErrAccessTokenTypeMismatch):
		return "typ_mismatch"
	default:
		return "verify_error"
	}
}

// confirmationFromCnf projects an RFC 7800 cnf claim onto the
// internal Confirmation shape.
func confirmationFromCnf(cnf map[string]string) *Confirmation {
	if len(cnf) == 0 {
		return nil
	}
	out := &Confirmation{}
	if v, ok := cnf[tokens.CnfJKT]; ok {
		out.JKT = v
	}
	if v, ok := cnf[tokens.CnfX5tS256]; ok {
		out.X5tS256 = v
	}
	if out.JKT == "" && out.X5tS256 == "" {
		return nil
	}
	return out
}

// jwtPayload returns the decoded payload segment of a compact JWS the
// caller has already verified. Padded base64url is tolerated alongside the
// unpadded form.
func jwtPayload(raw string) ([]byte, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) < 2 {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, false
		}
	}
	return payload, true
}

// extractAct re-parses raw to pull the act claim object. The
// AccessTokenVerifier projects only the standard claim set onto
// AccessTokenClaims; the act payload rides as an extension claim.
func extractAct(raw string) (map[string]any, error) {
	payload, ok := jwtPayload(raw)
	if !ok {
		return nil, errors.New("payload segment does not decode")
	}
	claims, err := jose.DecodeClaims(payload)
	if err != nil {
		return nil, err
	}
	return decodeAct(claims)
}

// decodeAct reads the act member of claims and of every act nested in it.
// An act that is not an object, or repeats a member, is refused rather than
// dropped: the issued token would otherwise lose its delegation history.
// [jose.DecodeClaims] bounds the depth.
func decodeAct(claims jose.Claims) (map[string]any, error) {
	var out map[string]any
	if claims.Has("act") {
		members, err := jose.DecodeClaims(claims["act"])
		if err != nil {
			return nil, fmt.Errorf("act: %w", err)
		}
		if _, err := decodeAct(members); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(claims["act"], &out); err != nil {
			return nil, fmt.Errorf("act: %w", err)
		}
		if len(out) == 0 {
			out = nil
		}
	}
	return out, nil
}

// normaliseAudience applies the OP-wide audience-label normalisation to
// every entry of aud so [TokenView.Audience] carries the same
// normalised form the policy-facing godoc promises. A nil input
// yields nil so callers do not need to special-case the empty set.
func normaliseAudience(aud []string) []string {
	if len(aud) == 0 {
		return nil
	}
	out := make([]string, len(aud))
	for i, v := range aud {
		out[i] = resourceindicator.NormalizeLabel(v)
	}
	return out
}

// decodeRequiredAudience handles the dual aud shape RFC 7519 §4.1.3
// mandates and rejects missing, empty, or malformed values.
func decodeRequiredAudience(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("aud claim missing")
	}
	audience, err := jose.DecodeAudience(raw)
	if err != nil {
		return nil, fmt.Errorf("aud claim malformed: %w", err)
	}
	if len(audience) == 0 {
		return nil, errors.New("aud claim empty")
	}
	if slices.Contains(audience, "") {
		return nil, errors.New("aud claim contains an empty audience")
	}
	return audience, nil
}

func decodeAndValidateIDTokenClaims(payload []byte, now time.Time, leeway time.Duration) (idTokenClaims, []string, string, error) {
	raw, err := jose.DecodeClaims(payload)
	if err != nil {
		return idTokenClaims{}, nil, reasonMalformed, fmt.Errorf("decode id_token claims: %w", err)
	}
	claims, err := projectIDTokenClaims(raw)
	if err != nil {
		return idTokenClaims{}, nil, reasonMalformed, fmt.Errorf("decode id_token claims: %w", err)
	}
	if err := claims.decodeTimes(raw); err != nil {
		return idTokenClaims{}, nil, reasonMissingClaim, err
	}
	audience, err := decodeRequiredAudience(raw["aud"])
	if err != nil {
		return idTokenClaims{}, nil, reasonMissingClaim, err
	}
	if err := validateIDTokenClaims(claims, audience, now, leeway); err != nil {
		return idTokenClaims{}, nil, classifyIDTokenClaimsErr(err), err
	}
	return claims, audience, "", nil
}

// validateIDTokenClaims enforces the OIDC Core 1.0 §2 required claim
// set and its time bounds. leeway tolerates an iat or nbf ahead of the
// clock; exp has none, since this OP issued the token. Token exchange
// cannot apply its mandatory source-token TTL cap unless exp is present.
func validateIDTokenClaims(claims idTokenClaims, audience []string, now time.Time, leeway time.Duration) error {
	switch {
	case claims.Issuer == "":
		return errors.New("iss claim missing")
	case claims.Subject == "":
		return errors.New("sub claim missing")
	case len(audience) == 0:
		return errors.New("aud claim missing")
	case claims.expiresAt.IsZero():
		return errors.New("exp claim missing")
	case claims.issuedAt.IsZero():
		return errors.New("iat claim missing")
	case len(audience) > 1 && claims.AuthorizedParty == "":
		return errors.New("azp claim missing for multiple audiences")
	}
	if !now.Before(claims.expiresAt) {
		return errIDTokenExpired
	}
	if claims.issuedAt.After(now.Add(leeway)) {
		return errors.New("iat claim is in the future")
	}
	if claims.notBefore.After(now.Add(leeway)) {
		return errors.New("nbf claim is in the future")
	}
	if !claims.issuedAt.Before(claims.expiresAt) {
		return errors.New("exp claim does not follow iat")
	}
	return nil
}

func classifyIDTokenClaimsErr(err error) string {
	if errors.Is(err, errIDTokenExpired) {
		return reasonExpired
	}
	return reasonMissingClaim
}

// idTokenClaims is the minimal projection of the OIDC Core 1.0 §2
// id_token claim set the lookup needs. A zero field is an absent claim.
type idTokenClaims struct {
	Issuer          string
	Subject         string
	AuthorizedParty string
	ClientID        string
	AuthTime        int64
	Confirmation    map[string]string
	Act             map[string]any

	issuedAt, expiresAt, notBefore time.Time
}

// projectIDTokenClaims reads every member but aud and the validity claims,
// whose faults the caller reports apart.
func projectIDTokenClaims(raw jose.Claims) (idTokenClaims, error) {
	var c idTokenClaims
	var err error
	for name, dst := range map[string]*string{
		"iss": &c.Issuer, "sub": &c.Subject, "azp": &c.AuthorizedParty, "client_id": &c.ClientID,
	} {
		if *dst, _, err = raw.String(name); err != nil {
			return idTokenClaims{}, err
		}
	}
	if c.AuthTime, err = tokens.DecodeAuthTime(raw); err != nil {
		return idTokenClaims{}, err
	}
	if c.Confirmation, err = tokens.DecodeConfirmation(raw); err != nil {
		return idTokenClaims{}, err
	}
	if c.Act, err = decodeAct(raw); err != nil {
		return idTokenClaims{}, err
	}
	return c, nil
}

// decodeTimes reads iat, exp and nbf.
func (c *idTokenClaims) decodeTimes(raw jose.Claims) error {
	for name, dst := range map[string]*time.Time{
		"iat": &c.issuedAt, "exp": &c.expiresAt, "nbf": &c.notBefore,
	} {
		at, _, err := raw.Time(name)
		if err != nil {
			return err
		}
		*dst = at
	}
	return nil
}
