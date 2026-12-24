package tokenendpoint

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/claimsconsent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/grants/authcode"
	"github.com/libraz/go-oidc-provider/internal/grants/refresh"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/pkce"
	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/internal/userclaims"
	"github.com/libraz/go-oidc-provider/op/store"
)

// handleAuthorizationCode implements the "grant_type=authorization_code"
// branch of RFC 6749 §4.1.3 and OIDC Core 1.0 §3.1.3.3. The function is a
// thin orchestration: client authentication, code exchange via
// [authcode.Exchanger], and token minting. Decomposing into named helpers
// keeps the cyclomatic complexity well under the project's cap.
func handleAuthorizationCode(w http.ResponseWriter, r *http.Request, deps Deps) {
	ctx := r.Context()
	// Proof verification, client authentication, and the proof's
	// replay marking run in the order [authenticateWithDPoP] documents.
	dpopOut, client, ok := authenticateWithDPoP(ctx, w, r, deps, grantTypeAuthorizationCode)
	if !ok {
		return
	}
	in, ok := parseAuthCodeRequest(w, r)
	if !ok {
		return
	}
	in.ClientID = client.ID
	authorizationDetails, ok := parseTokenAuthorizationDetails(w, r, deps, client)
	if !ok {
		return
	}
	binding, _, ok := bindRequest(w, r, deps, client, dpopOut)
	if !ok {
		return
	}
	// The gates read the code's record but run before it is consumed, so a
	// request that fails them does not spend the owner's code.
	in.Admit = func(x *authcode.Exchanged) error {
		if checkTokenScopeAllowlist(w, deps, client.ID, x.Scope) &&
			requireRegisteredScopes(w, client, x.Scope) &&
			enforcePKCEDowngradeGuard(w, client, x) &&
			enforceDPoPJKTBinding(w, x, binding) &&
			admitAuthorizationDetails(ctx, w, deps, client, x, authorizationDetails) {
			return nil
		}
		return errRedemptionRefused
	}
	exchanged, ok := exchangeAuthCode(ctx, w, deps, in)
	if !ok {
		return
	}
	user, err := lookupLiveSubject(ctx, deps, exchanged.Subject)
	if err != nil {
		if errors.Is(err, revocation.ErrSubjectDeprovisioned) {
			retireDeprovisionedGrant(ctx, deps, deprovisionedRedemption{
				ClientID:  client.ID,
				Subject:   exchanged.Subject,
				GrantType: grantTypeAuthorizationCode,
				GrantID:   exchanged.GrantID,
			})
		}
		writeSubjectLookupError(ctx, w, deps, err)
		return
	}
	issueAuthCodeResponse(ctx, w, deps, client, in.Code, exchanged, user, binding, authorizationDetails)
}

// admitAuthorizationDetails refuses a requested authorization_details entry
// the code's grant does not carry, before the code is consumed. A grant
// that cannot be read fails the request and leaves the code unspent. On a
// consumed code the gate lets the exchange go on: a refusal here would hide a
// replay, and a redemption reads the grant again before it issues.
func admitAuthorizationDetails(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	client *store.Client,
	x *authcode.Exchanged,
	requested []map[string]any,
) bool {
	if len(requested) == 0 {
		return true
	}
	authCtx, err := codeAuthContext(ctx, deps, client, x)
	if err != nil && !x.ConsumedAt.IsZero() {
		endpointsupport.LogFault(ctx, deps.audit(), "authorization_details were not checked on a used authorization code: its grant could not be read",
			endpointsupport.ServerFault{
				Endpoint: auditevent.EndpointToken, Stage: auditevent.StageGrantLookup, ClientID: client.ID, Err: err,
			})
		return true
	}
	if err != nil {
		deps.faults.keep()
		failToken(ctx, w, deps, auditevent.StageGrantLookup, err)
		return false
	}
	_, ok := reduceAuthorizationDetails(w, requested, authCtx.AuthorizationDetails)
	return ok
}

// authCodeInputs is the de-structured view of the form parameters the
// handler consumes for the authorization_code grant.
type authCodeInputs struct {
	Code         string
	RedirectURI  string
	CodeVerifier string
	ClientID     string

	// Admit carries the handler's record-dependent gates; it writes the
	// refusal itself and returns [errRedemptionRefused].
	Admit func(*authcode.Exchanged) error
}

// errRedemptionRefused reports that an [authCodeInputs.Admit] gate refused
// the code and has already written the response.
var errRedemptionRefused = errors.New("tokenendpoint: authorization code redemption refused")

// parseAuthCodeRequest validates the required form fields and returns
// them. On failure it writes the response and returns ok=false.
func parseAuthCodeRequest(w http.ResponseWriter, r *http.Request) (authCodeInputs, bool) {
	in := authCodeInputs{
		Code:         r.PostForm.Get("code"),
		RedirectURI:  r.PostForm.Get("redirect_uri"),
		CodeVerifier: r.PostForm.Get("code_verifier"),
	}
	switch {
	case in.Code == "":
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidRequest, "code is required")
		return authCodeInputs{}, false
	case in.RedirectURI == "":
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidRequest, "redirect_uri is required")
		return authCodeInputs{}, false
	}
	// PKCE enforcement is profile-conditional: when the issued code
	// carries a code_challenge, [authcode.Exchanger.Exchange] verifies
	// the presented code_verifier and surfaces ErrVerifierMismatch /
	// ErrVerifierFormat. When it does not, Exchange refuses any
	// supplied verifier (downgrade guard). Letting an empty verifier
	// fall through here lets a non-PKCE code redeem against the
	// authorize policy that issued it; the gate cannot be lifted at
	// /token because the token endpoint does not know the active
	// profile. The complementary defence-in-depth check —
	// [enforcePKCEDowngradeGuard] — runs before the code is consumed and rejects
	// public-client codes that lack a challenge (RFC 9700 §2.1.1)
	// regardless of whether a verifier was supplied.
	return in, true
}

// exchangeAuthCode runs the [authcode.Exchanger] and translates sentinel
// errors into the wire form. Returns ok=false when a response has
// already been written.
func exchangeAuthCode(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	in authCodeInputs,
) (*authcode.Exchanged, bool) {
	exchanger, err := authcode.NewExchanger(authcode.ExchangerConfig{
		Store: deps.Codes,
		Clock: deps.Clock,
	})
	if err != nil {
		failToken(ctx, w, deps, auditevent.StageConfiguration, err)
		return nil, false
	}
	// One section from the read that finds a replay to its revocation, so that
	// a shutdown cannot find the count at zero between the two; no test reaches
	// that moment. The exchange itself decides what outlives the caller.
	_, release := timex.Linger(ctx, timex.SettleTimeout)
	defer release()
	deps.faults.spend()
	exchanged, err := exchanger.Exchange(ctx, authcode.ExchangeInput{
		Code:         in.Code,
		ClientID:     in.ClientID,
		RedirectURI:  in.RedirectURI,
		CodeVerifier: in.CodeVerifier,
		Admit:        in.Admit,
	})
	if err != nil {
		writeAuthCodeExchangeError(ctx, w, deps, in, err)
		return nil, false
	}
	deps.audit().Emit(ctx, audit.Event{
		Name:     auditCodeConsumed,
		Level:    audit.LevelInfo,
		Message:  "authorization code consumed",
		ActorID:  exchanged.Subject,
		ClientID: in.ClientID,
		Extras: map[string]any{
			"code_id":     audit.Fingerprint(in.Code),
			"grant_id":    exchanged.GrantID,
			"scope":       append([]string(nil), exchanged.Scope...),
			"consumed_at": exchanged.ConsumedAt,
		},
	})
	return exchanged, true
}

// writeAuthCodeExchangeError maps the sentinels surfaced by
// [authcode.Exchanger] onto wire codes. When the error is a code replay
// the handler additionally walks any descendant refresh tokens and
// revokes them; the walk is best-effort because the token endpoint
// still owes the caller invalid_grant regardless of the bookkeeping
// outcome.
func writeAuthCodeExchangeError(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	in authCodeInputs,
	err error,
) {
	switch {
	case errors.Is(err, errRedemptionRefused):
		// The gate has written the response.
	case errors.Is(err, authcode.ErrCodeMissing),
		errors.Is(err, authcode.ErrCodeExpired),
		errors.Is(err, authcode.ErrClientMismatch):
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidGrant, "authorization code rejected")
	case errors.Is(err, authcode.ErrRedirectURIMismatch):
		// The wire answer stays generic; the audit stream names the cause.
		deps.audit().Emit(ctx, audit.Event{
			Name:     auditRedirectURIMismatch,
			Level:    audit.LevelWarn,
			Message:  "redirect_uri does not match the authorization request",
			ClientID: in.ClientID,
			Extras:   map[string]any{"endpoint": "token", "redirect_uri": in.RedirectURI},
		})
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidGrant, "authorization code rejected")
	case errors.Is(err, authcode.ErrCodeReplayed):
		// A replayed code is treated as evidence that the
		// chain is compromised. Revoke every refresh token descended
		// from the same grant before responding.
		emitCodeReplayDetected(ctx, deps, in, authcode.ReplayGrantID(err))
		revokeChainForCode(ctx, deps, in, authcode.ReplayGrantID(err))
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidGrant, "authorization code rejected")
	case errors.Is(err, pkce.ErrChallengeMethodUnsupported),
		errors.Is(err, pkce.ErrVerifierFormat),
		errors.Is(err, pkce.ErrVerifierMismatch):
		deps.audit().Emit(ctx, audit.Event{
			Name:     auditPKCEViolation,
			Level:    audit.LevelWarn,
			Message:  "PKCE verification failed",
			ClientID: in.ClientID,
			Extras:   map[string]any{"endpoint": "token", "reason": pkceViolationReason(err)},
		})
		endpointsupport.WriteOAuthError(w, http.StatusBadRequest, errInvalidGrant, "PKCE verification failed")
	default:
		failToken(ctx, w, deps, auditevent.StageCodeRedeem, err)
	}
}

// pkceViolationReason names a PKCE rejection without echoing the verifier.
func pkceViolationReason(err error) string {
	switch {
	case errors.Is(err, pkce.ErrChallengeMethodUnsupported):
		return "challenge_method_unsupported"
	case errors.Is(err, pkce.ErrVerifierFormat):
		return "verifier_format"
	default:
		return "verifier_mismatch"
	}
}

func emitCodeReplayDetected(ctx context.Context, deps Deps, in authCodeInputs, grantID string) {
	audit.EmitDetached(ctx, deps.audit(), audit.Event{
		Name:     auditCodeReplayDetected,
		Level:    audit.LevelWarn,
		Message:  "authorization-code replay detected",
		ClientID: in.ClientID,
		Extras: map[string]any{
			"code_id":  audit.Fingerprint(in.Code),
			"grant_id": grantID,
		},
	})
}

// revokeChainForCode revokes every refresh token whose GrantID matches
// the replayed code's grant. RFC 6749 §4.1.2 says that when an
// authorization code is used more than once the AS MUST revoke "all
// tokens previously issued based on that authorization code"; this is
// the implementation of that MUST.
//
// The JWT-AT half of the cascade dispatches on
// [Deps.RevocationStrategy]:
//
//   - [store.RevocationStrategyJTIRegistry] flips Revoked on every per-AT
//     shadow row keyed by GrantID (O(N) writes per
//     cascade where N is the number of live ATs under the grant).
//   - [store.RevocationStrategyGrantTombstone] writes a single
//     [store.GrantTombstone] keyed on GrantID. Verifiers consult the
//     tombstone via the AT's "gid" private claim and reject the token
//     when "iat <= RevokedAt"; the cascade therefore covers every live
//     AT under the grant in O(1) writes.
//   - [store.RevocationStrategyNone] skips the JWT-AT cascade entirely.
//     JWT ATs minted before the cascade live until exp; the embedder
//     opted out of server-side JWT revocation by selecting this
//     strategy.
//
// The opaque-AT cascade and the refresh-token cascade run in all three
// branches: the opaque-AT path is intrinsically per-token and the
// refresh-token cascade is always required to satisfy RFC 6749
// §4.1.2.
//
// The walk is best-effort: replayGrantID is preferred because some stores hide
// consumed rows from Find. For older stores that only expose consumed rows via
// Find, the function falls back to looking the code up before returning. When
// that lookup fails the tokens stay valid, and [auditTokenRevokeFailed] says so.
func revokeChainForCode(ctx context.Context, deps Deps, in authCodeInputs, replayGrantID string) {
	ctx, cancel := timex.Detach(ctx, timex.DetachTimeout)
	defer cancel()
	grantID := replayGrantID
	if grantID == "" {
		rec, err := deps.Codes.Find(ctx, in.Code)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			extras := auditevent.FailureExtras(auditevent.StageCodeLookup, false)
			extras["surface"] = teardownReasonCodeReplay + "_code_lookup"
			audit.EmitDetached(ctx, deps.audit(), audit.Event{
				Name:     auditTokenRevokeFailed,
				Level:    audit.LevelError,
				Message:  "the tokens of a replayed authorization code were not revoked: its grant could not be read",
				ClientID: in.ClientID,
				Extras:   extras,
				Cause:    err,
			})
		}
		if err != nil || rec == nil {
			return
		}
		grantID = rec.GrantID
	}
	if grantID == "" {
		return
	}
	// The teardown also closes the grant to issuance under every
	// strategy; an exchange racing it that persists a credential the
	// teardown could not see refuses and retires it at its post-persist
	// grant-closure check.
	out := grantTeardown(deps, teardownReasonCodeReplay).Run(ctx, revocation.WholeGrant(grantID))
	reportTeardown(ctx, deps, out, auditTokenRevokeFailed, teardownReasonCodeReplay,
		teardownOwner{ClientID: in.ClientID, GrantID: grantID})
}

// issueAuthCodeResponse mints the access token, optionally a refresh
// token, and the id_token, then writes the success body. The binding
// argument carries the sender-constraint fields (cnf.jkt for DPoP,
// cnf.x5t#S256 for mTLS) extracted from the inbound request; an
// empty binding produces a plain bearer response. user is the subject's
// record [lookupLiveSubject] resolved.
func issueAuthCodeResponse(
	ctx context.Context,
	w http.ResponseWriter,
	deps Deps,
	client *store.Client,
	code string,
	exchanged *authcode.Exchanged,
	user *store.User,
	binding tokenBinding,
	requestedAuthorizationDetails []map[string]any,
) {
	now := deps.now().UTC()
	authCtx, err := codeAuthContext(ctx, deps, client, exchanged)
	if err != nil {
		failToken(ctx, w, deps, auditevent.StageGrantLookup, err)
		return
	}
	if err := requireAuthTimeForIDToken(client, exchanged.Scope, authCtx.AuthTime); err != nil {
		failTokenDescribed(ctx, w, deps, auditevent.StageAuthTimeRead, err, "required auth_time is unavailable")
		return
	}
	authorizationDetails, ok := reduceAuthorizationDetails(w, requestedAuthorizationDetails, authCtx.AuthorizationDetails)
	if !ok {
		return
	}
	publicSubject, err := projectPublicSubject(ctx, deps, exchanged.Subject, client)
	if err != nil {
		failToken(ctx, w, deps, auditevent.StageSubjectProject, err)
		return
	}
	chainID, err := refresh.NewChainID()
	if err != nil {
		failToken(ctx, w, deps, auditevent.StageRandomGenerate, err)
		return
	}
	accessToken, err := mintAccessToken(
		ctx,
		deps,
		exchanged.Subject,
		publicSubject,
		client.ID,
		exchanged.GrantID,
		exchanged.Scope,
		exchanged.Resource,
		now,
		authCtx.AuthTime,
		binding,
		authorizationDetails,
		accessTokenOverrides{Authorization: &authCtx, ChainID: chainID},
	)
	if err != nil {
		failToken(ctx, w, deps, auditevent.StageAccessTokenIssue, err)
		return
	}
	var idToken string
	if oidcscope.ContainsOpenID(exchanged.Scope) {
		idTokenExtra := idTokenExtraClaims(deps, user, exchanged.Scope, authCtx.Claims)
		idToken, err = mintAuthCodeIDToken(deps, mintIDTokenInput{
			Subject:     publicSubject,
			ClientID:    client.ID,
			Nonce:       exchanged.Nonce,
			AccessToken: accessToken,
			Code:        code,
			Now:         now,
			AuthTime:    authCtx.AuthTime,
			ACR:         authCtx.ACR,
			AMR:         authCtx.AMR,
			Claims:      authCtx.Claims,
			Extra:       idTokenExtra,
		})
		if err != nil {
			revokeOrphanedOpaqueAccessToken(ctx, deps, exchanged.GrantID, accessToken)
			failToken(ctx, w, deps, auditevent.StageIDTokenIssue, err)
			return
		}
		idToken, err = maybeEncryptIDToken(ctx, deps, client, idToken)
		if err != nil {
			revokeOrphanedOpaqueAccessToken(ctx, deps, exchanged.GrantID, accessToken)
			failToken(ctx, w, deps, auditevent.StageIDTokenEncrypt, err)
			return
		}
	}
	refreshIn := builtinRefreshIssuance(deps, client)
	refreshIn.Subject = exchanged.Subject
	refreshIn.IssuedSubject = publicSubject
	refreshIn.GrantID = exchanged.GrantID
	refreshIn.Scope = exchanged.Scope
	refreshIn.Resource = exchanged.Resource
	refreshIn.Nonce = exchanged.Nonce
	refreshIn.Binding = binding
	refreshIn.Origin = store.RefreshOriginAuthCode
	refreshIn.ChainID = chainID
	refreshIn.AuthCtx = authCtx.withAuthorizationDetails(authorizationDetails)
	refreshToken, err := issueRefreshToken(ctx, deps, refreshIn)
	if err != nil {
		revokeOrphanedOpaqueAccessToken(ctx, deps, exchanged.GrantID, accessToken)
		failToken(ctx, w, deps, auditevent.StageRefreshTokenIssue, err)
		return
	}
	if !refuseIssuanceUnderClosedGrant(ctx, w, deps, issuedUnderGrant{
		GrantID:      exchanged.GrantID,
		Origin:       store.RefreshOriginAuthCode,
		IssuedAt:     exchanged.IssuedAt,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
	}, "authorization code rejected") {
		return
	}
	writeSuccess(w, successResponse{
		AccessToken:          accessToken,
		TokenType:            binding.tokenTypeFor(),
		ExpiresIn:            int64(deps.AccessTokenTTL.Seconds()),
		RefreshToken:         refreshToken,
		IDToken:              idToken,
		Scope:                oidcscope.Join(exchanged.Scope),
		AuthorizationDetails: issuedAuthorizationDetails(deps, exchanged.Resource, accessTokenOverrides{}, authorizationDetails),
		GrantID:              grantIDForResponse(deps, exchanged.GrantID),
	})
}

// revokeOrphanedOpaqueAccessToken revokes the opaque access-token row this
// exchange just minted, when the auth-code exchange fails after the row was
// persisted but before the token value reached the client. The raw token is
// never written to the response (or logged) on these error paths, so no party
// holds a usable bearer; this only stops a dead, still-valid row from
// lingering until TTL/GC.
//
// The scope is the token, not the grant. [reuseOrCreateGrant] hands the same
// GrantID to every exchange of a (subject, client) pair, so a grant-wide
// retirement here would revoke the live access tokens of earlier successful
// exchanges — a transient id_token signing or JWE fault would log the user
// out of every resource server rather than failing one refresh.
//
// accessToken is empty on paths that failed before the mint; the teardown
// then has nothing to retire. The substore is nil for JWT-only embedders and
// RevokeByID is idempotent when no row matches, so both collapse to a no-op.
func revokeOrphanedOpaqueAccessToken(ctx context.Context, deps Deps, grantID, accessToken string) {
	ctx, cancel := timex.Detach(ctx, timex.DetachTimeout)
	defer cancel()
	out := grantTeardown(deps, teardownReasonOrphanedMint).
		Run(ctx, revocation.IssuedCredentials(accessToken, ""))
	reportTeardown(ctx, deps, out, auditTokenRevokeFailed, teardownReasonOrphanedMint, teardownOwner{GrantID: grantID})
}

// grantIDForResponse returns grantID for the token response only when the
// Grant Management draft is enabled; otherwise it returns "" so the
// grant_id member is omitted and the non-GM response shape is unchanged.
func grantIDForResponse(deps Deps, grantID string) string {
	if !deps.GrantManagementEnabled {
		return ""
	}
	return grantID
}

// mintIDTokenInput collects the parameters [mintAuthCodeIDToken] needs.
// The struct exists so the function stays under the linter's parameter
// limit.
type mintIDTokenInput struct {
	Subject     string
	ClientID    string
	Nonce       string
	AccessToken string
	Code        string
	Now         time.Time
	AuthTime    int64
	ACR         string
	AMR         []string
	Claims      *authorize.ClaimsRequest

	// Extra is the projected non-standard claim set assembled from the
	// grant's persisted OIDC Core 1.0 §5.5 "claims" payload (id_token
	// location). Empty / nil leaves the encoded JWT free of additions
	// beyond the standard fields. Standard-claim collisions are
	// rejected by [tokens.SignIDToken].
	Extra map[string]any
}

// projectPublicSubject maps the OP-internal subject onto the per-client
// value egress representations carry. An empty raw subject never reaches
// the projector: the projection is defined over an authenticated end
// user (OIDC Core 1.0 §8.1), and forwarding the empty string would let an
// embedder's projector invent a subject for a grant that certifies nobody.
func projectPublicSubject(ctx context.Context, deps Deps, raw string, client *store.Client) (string, error) {
	if raw == "" {
		return "", errors.New("tokenendpoint: cannot project an empty subject")
	}
	if deps.SubjectProjector == nil {
		return raw, nil
	}
	projected, err := deps.SubjectProjector(ctx, raw, client)
	if err != nil {
		return "", err
	}
	if projected == "" {
		return "", errors.New("tokenendpoint: SubjectProjector returned empty subject")
	}
	return projected, nil
}

// mintAccessToken issues an access token in the wire format the
// configured policy selects for the request's RFC 8707 resource
// indicator. The function is a thin format-dispatch shim:
// [store.AccessTokenFormatJWT] routes through [mintJWTAccessToken]
// (RFC 9068) and [store.AccessTokenFormatOpaque] routes through
// [mintOpaqueAccessToken] (32-byte random + hashed shadow row). The
// caller threads the same binding / TTL / scope / audience metadata
// regardless of format so refresh-token rotations and the
// /token-success response stay format-agnostic.
//
// rawSubject is the OP-internal stable user identifier; publicSubject
// is the per-client value that egress representations ("sub" claim on
// JWT access tokens, introspection response on opaque tokens) MUST
// carry; the opaque row records it as IssuedSubject. Callers compute
// publicSubject via [projectPublicSubject] so
// every "sub" visible to the client / RS matches the id_token "sub"
// (RFC 9068 §3). Stores retain the raw value so userinfo /
// introspection / revocation lookups continue to key on the stable
// internal identifier — except a GrantID-less opaque row, which records
// publicSubject: with no grant behind it a reader cannot tell the raw
// value is internal, and would hand it out unprojected. For
// client_credentials and other non-end-user grants the two values are
// identical.
//
// grantID is empty for grants without an authorize-side record
// (client_credentials synthesises one upstream so the cascade still
// works); the JWT registry stores the empty string verbatim and
// RevokeByGrant treats the empty grant as a no-op. The opaque path
// stores the same empty string on the row's GrantID column.
//
// authorizationDetails is the full set the request was granted; the token
// receives only the elements meant for its audience.
//
// The optional [accessTokenOverrides] carries the per-request mint
// parameters only some grants state; see the type's field docs.
func mintAccessToken(
	ctx context.Context,
	deps Deps,
	rawSubject, publicSubject, clientID, grantID string,
	scope []string,
	resource string,
	now time.Time,
	authTime int64,
	binding tokenBinding,
	authorizationDetails []map[string]any,
	overrides ...accessTokenOverrides,
) (string, error) {
	over := accessTokenOverrides{}
	if len(overrides) > 0 {
		over = overrides[0]
	}
	if over.TTL <= 0 {
		over.TTL = deps.AccessTokenTTL
	}
	authorizationDetails = issuedAuthorizationDetails(deps, resource, over, authorizationDetails)
	format := store.AccessTokenFormatJWT
	if !over.ForceJWT {
		format = accessTokenFormat(deps, resource)
	}
	switch format {
	case store.AccessTokenFormatOpaque:
		recorded := rawSubject
		if grantID == "" {
			recorded = publicSubject
		}
		return mintOpaqueAccessToken(ctx, deps, recorded, publicSubject, clientID, grantID, scope, resource, now, authTime, binding, authorizationDetails, over)
	case store.AccessTokenFormatJWT:
		fallthrough
	default:
		return mintJWTAccessToken(ctx, deps, rawSubject, publicSubject, clientID, grantID, scope, resource, now, authTime, binding, authorizationDetails, over)
	}
}

// accessTokenAudience returns the audience of a minted access token: the set a
// custom grant states, else the requested resource, else the issuer.
func accessTokenAudience(deps Deps, resource string, over accessTokenOverrides) []string {
	switch {
	case len(over.Audience) > 0:
		return append([]string(nil), over.Audience...)
	case resource != "":
		return []string{resource}
	default:
		return []string{deps.Issuer}
	}
}

// accessTokenOverrides carries the mint parameters a grant may state
// per request. The zero value is what the four built-in grants pass:
// the OP's configured access-token TTL, the format the policy resolves
// for the request's resource indicator, the audience derived from that
// same indicator, and no handler-supplied claims.
type accessTokenOverrides struct {
	// TTL is the lifetime stamped on the token and, for the opaque
	// shape, on its shadow row. Zero or negative falls back to
	// [Deps.AccessTokenTTL]. A grant that advertises a shorter
	// expires_in than the OP's global lifetime (a custom grant whose
	// handler bounded the credential to the material it was derived
	// from) MUST state it here, or the minted token would outlive the
	// lifetime the client was told about.
	TTL time.Duration

	// Audience replaces the single resource-indicator audience on the
	// JWT shape. It exists for the custom-grant bound mint, which is
	// the only issuance path whose audience is a set rather than one
	// RFC 8707 resource indicator. The opaque shape ignores it: the
	// shadow row carries exactly one audience column, so a caller
	// stating an audience set pins [ForceJWT] as well.
	Audience []string

	// Extra are the handler-supplied private claims merged onto the
	// JWT shape. The opaque shape drops them — its row carries no
	// claim map — which is why a caller whose claims are load-bearing
	// pins [ForceJWT].
	Extra map[string]any

	// ForceJWT pins the wire shape to the RFC 9068 JWT form regardless
	// of what [Deps.AccessTokenFormatFor] resolves for the request.
	// Only the custom-grant bound mint sets it: the handler states its
	// claims (a token-exchange act chain among them) and its audience
	// set on the response, and neither survives the opaque shadow row,
	// so an opaque deployment would silently hand the resource server
	// a token stripped of the delegation record. The exclusion is
	// documented on op.WithAccessTokenFormat and op.BoundAccessToken.
	ForceJWT bool

	// Authorization is the per-authorization state of an
	// authorization_code lineage (code exchange and refresh). Both shapes
	// carry its acr and amr. The opaque shape also records the claims
	// request; the JWT shape carries its userinfo member, as {} when
	// there is none. Nil for grants with no such authorization.
	Authorization *authContext

	// ACR and AMR are what a grant without an [Authorization] stamps on the
	// token in either shape (device, CIBA). They never switch on the
	// claims-request handling Authorization implies. Ignored when
	// Authorization is set.
	ACR string
	AMR []string

	// ChainID is the refresh chain the token goes out with; the opaque
	// shape records it so a rotation of that chain retires the token and
	// no other. Empty when no chain can be issued alongside.
	ChainID string
}

// mintJWTAccessToken signs the JWT-shaped access token (RFC 9068) and,
// when the configured strategy is [store.RevocationStrategyJTIRegistry]
// and the registry is non-nil, registers a matching shadow row so the
// userinfo / introspection / revocation paths can reject the token
// after a future revocation (RFC 6749 §4.1.2).
//
// Under the default [store.RevocationStrategyGrantTombstone] the
// issuance path is purely compute-bound: the access token carries the
// originating GrantID in its "gid" private claim and the verifier
// consults the per-grant tombstone substore at use, so no shadow row
// is written here.
//
// Under [store.RevocationStrategyNone] no shadow row is written and
// the verifier skips the revocation check entirely; JWT access tokens
// live until exp.
//
// The "gid" claim is populated unconditionally (RFC 7519 §4.3 private
// claim) so a future strategy switch -- or an embedder whose verifier
// runs ahead of the OP it talks to -- can rely on the claim being
// present. The wire form uses omitempty, so empty grantID values
// (synthetic client_credentials grants that elect not to allocate one)
// remain absent on the wire.
//
// When the binding carries a DPoP JKT (RFC 9449 §6) or an mTLS
// thumbprint (RFC 8705 §3.1) the token is sender-constrained: the
// "cnf" claim carries the corresponding member ("jkt" or "x5t#S256")
// and the resource server is expected to verify a matching proof on
// every use of the token.
func mintJWTAccessToken(
	ctx context.Context,
	deps Deps,
	rawSubject, publicSubject, clientID, grantID string,
	scope []string,
	resource string,
	now time.Time,
	authTime int64,
	binding tokenBinding,
	authorizationDetails []map[string]any,
	over accessTokenOverrides,
) (string, error) {
	jti, err := keys.RandomBase64URL(keys.IdentifierBytes)
	if err != nil {
		return "", err
	}
	expiresAt := tokens.ExpiresIn(now, over.TTL)
	claims := tokens.AccessTokenClaims{
		Issuer:               deps.Issuer,
		Subject:              publicSubject,
		Audience:             accessTokenAudience(deps, resource, over),
		ClientID:             clientID,
		IssuedAt:             now.Unix(),
		ExpiresAt:            expiresAt,
		JTI:                  jti,
		Scope:                append([]string(nil), scope...),
		AuthTime:             authTime,
		Confirmation:         binding.confirmation(),
		GrantID:              grantID,
		AuthorizationDetails: authorizationDetails,
		UserInfoClaims:       userInfoClaimsRequest(over),
		Extra:                cloneClaimsMap(over.Extra),
	}
	// RFC 9068 §2.2.1: the acr / amr the opaque row carries too, so a
	// resource server's step-up check reads the same value in either format.
	if a := over.Authorization; a != nil {
		claims.ACR = a.ACR
		claims.AMR = append([]string(nil), a.AMR...)
	} else {
		claims.ACR = over.ACR
		claims.AMR = append([]string(nil), over.AMR...)
	}
	signed, err := tokens.SignAccessToken(activeSigningKey(deps), claims)
	if err != nil {
		return "", err
	}
	if deps.RevocationStrategy == store.RevocationStrategyJTIRegistry && deps.AccessTokens != nil {
		if err := deps.AccessTokens.Register(ctx, store.AccessTokenRecord{
			JTI:      jti,
			GrantID:  grantID,
			Subject:  rawSubject,
			ClientID: clientID,
			Scopes:   append([]string(nil), scope...),
			IssuedAt: now,
			// A verifier reads a missing row as "not revoked", so the row
			// outlives the leeway it accepts the token for past exp.
			ExpiresAt: time.Unix(expiresAt, 0).Add(revocation.ClockSkewAllowance).UTC(),
		}); err != nil {
			return "", err
		}
	}
	return signed, nil
}

// mintOpaqueAccessToken mints a 32-byte random opaque access token
// and persists a matching shadow row so verification at the
// boundaries the OP serves (userinfo, introspection, revocation) has
// the metadata it needs to project. The wire bytes carry no claims;
// the row carries every field the JWT path encodes so introspection
// can return RFC 7662 §2.2 metadata and the cnf thumbprint stays
// re-verifiable on every use.
//
// authTime == 0 (e.g. client_credentials, which has no end-user
// authentication) maps to the row's zero-valued AuthTime so the
// introspection / userinfo paths can omit auth_time uniformly.
func mintOpaqueAccessToken(
	ctx context.Context,
	deps Deps,
	subject, issuedSubject, clientID, grantID string,
	scope []string,
	resource string,
	now time.Time,
	authTime int64,
	binding tokenBinding,
	authorizationDetails []map[string]any,
	over accessTokenOverrides,
) (string, error) {
	if deps.OpaqueAccessTokens == nil {
		// The op.New validator rejects this configuration at
		// construction time, so reaching it here means a manual
		// Deps was misconfigured. Fail the request with server_error
		// rather than minting a credential we cannot persist.
		return "", errors.New("tokenendpoint: opaque format requested but OpaqueAccessTokens substore is nil")
	}
	raw, err := tokens.MintOpaqueAccessToken()
	if err != nil {
		return "", err
	}
	expiresAt := tokens.ExpiresIn(now, over.TTL)
	audience := deps.Issuer
	if resource != "" {
		audience = resource
	}
	rec := &store.OpaqueAccessToken{
		ID:                    raw,
		GrantID:               grantID,
		Subject:               subject,
		IssuedSubject:         issuedSubject,
		ClientID:              clientID,
		Scope:                 append([]string(nil), scope...),
		Audience:              audience,
		AuthTime:              tokens.TimeFromUnix(authTime),
		AuthorizationDetails:  authorize.CloneAuthorizationDetails(authorizationDetails),
		AuthorizationRecorded: true,
		DPoPJKT:               binding.DPoPJKT,
		MTLSCertThumbprint:    binding.MTLSThumbprint,
		ChainID:               over.ChainID,
		IssuedAt:              now,
		ExpiresAt:             time.Unix(expiresAt, 0).UTC(),
	}
	if a := over.Authorization; a != nil {
		rec.ACR = a.ACR
		rec.AMR = append([]string(nil), a.AMR...)
		rec.Claims = cloneClaimsMap(a.EncodedClaims)
	} else {
		rec.ACR = over.ACR
		rec.AMR = append([]string(nil), over.AMR...)
	}
	if err := deps.OpaqueAccessTokens.Save(ctx, rec); err != nil {
		return "", err
	}
	return raw, nil
}

// userInfoClaimsRequest keeps the userinfo member of the claims request,
// the only part /userinfo reads off a JWT access token. A lineage that
// carries claims gets an empty map when there is nothing to keep.
func userInfoClaimsRequest(over accessTokenOverrides) map[string]any {
	if over.Authorization == nil {
		return nil
	}
	c := authorize.DecodeClaimsFromGrant(over.Authorization.EncodedClaims)
	if c == nil || len(c.UserInfo) == 0 {
		return map[string]any{}
	}
	return authorize.EncodeClaimsToGrant(&authorize.ClaimsRequest{UserInfo: c.UserInfo})
}

// cloneClaimsMap copies a claims map; an empty map collapses to nil so the
// omitempty tags drop it.
func cloneClaimsMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	return maps.Clone(in)
}

// mintAuthCodeIDToken signs the OIDC id_token issued in response to an
// authorization_code exchange. at_hash and c_hash are populated per
// OIDC Core §3.1.3.6 / §3.3.2.10 because the code-flow id_token is the
// one that benefits the most from the binding.
func mintAuthCodeIDToken(deps Deps, in mintIDTokenInput) (string, error) {
	key := activeSigningKey(deps)
	atHash, err := tokens.HashForAlg(in.AccessToken, key.Alg)
	if err != nil {
		return "", err
	}
	cHash, err := tokens.HashForAlg(in.Code, key.Alg)
	if err != nil {
		return "", err
	}
	claims := deps.idTokenClaims(in.Subject, in.ClientID, in.Now)
	claims.AuthTime = in.AuthTime
	claims.Nonce = in.Nonce
	claims.AtHash = atHash
	claims.CHash = cHash
	claims.ACR = idTokenACRForClaims(in.ACR, in.Claims)
	claims.AMR = append([]string(nil), in.AMR...)
	claims.Extra = in.Extra
	return tokens.SignIDToken(key, claims)
}

func idTokenACRForClaims(acr string, req *authorize.ClaimsRequest) string {
	spec, ok := req.IDTokenSpec("acr")
	if !ok || !spec.Essential {
		return acr
	}
	if len(spec.Values) == 0 && spec.Value == nil {
		return acr
	}
	if spec.Allows(acr) {
		return acr
	}
	return ""
}

// builtinRefreshIssuance returns the [refreshIssuance] shape the four
// built-in grants share: the OIDC Core 1.0 §11 scope predicate applies,
// and a response that does not qualify drops the credential silently
// because "this grant carries no offline access" is an ordinary
// outcome rather than something an operator needs to see.
func builtinRefreshIssuance(deps Deps, client *store.Client) refreshIssuance {
	return refreshIssuance{
		Client: client,
		ScopeEligible: func(scope []string) bool {
			return clientPermitsRefresh(client, scope, deps.refreshPolicy())
		},
	}
}

func requireAuthTimeForIDToken(client *store.Client, scope []string, authTime int64) error {
	if client == nil || !client.RequireAuthTime || !oidcscope.ContainsOpenID(scope) {
		return nil
	}
	if authTime != 0 {
		return nil
	}
	return errors.New("tokenendpoint: require_auth_time cannot be satisfied")
}

// authContext captures the per-authorization state the issuance paths
// read: what the id_token reports about the authentication, the
// authorization_details the response echoes and the OIDC Core 1.0 §5.5
// claims request. Empty values are valid: the encoder omits omitempty
// claims when the relevant field is zero.
type authContext struct {
	AuthTime int64
	ACR      string
	AMR      []string

	// Claims is the decoded OIDC Core 1.0 §5.5 claims request the
	// id_token issuer projects. Nil when the authorization carried none
	// or [Deps.ClaimsParameterEnabled] is off.
	Claims *authorize.ClaimsRequest

	// EncodedClaims is the same request in the [store.Grant.Claims]
	// encoding, carried onto the refresh chain and access tokens.
	EncodedClaims map[string]any

	// AuthorizationDetails is the RFC 9396 authorization_details the
	// authorization granted. The token endpoint echoes it on the
	// response (RFC 9396 §6). Nil when it granted none.
	AuthorizationDetails []map[string]any
}

func (c authContext) withAuthorizationDetails(details []map[string]any) authContext {
	c.AuthorizationDetails = details
	return c
}

// authContextOf adapts the state [tokens.ResolveAuthorization] resolved.
// This is the only place the token endpoint decodes a claims request, so
// [Deps.ClaimsParameterEnabled] gates every id_token it issues.
//
// g is the client's own grant or nil: a claim is released only while the
// consent on it and the registration of client cover the claim.
func authContextOf(deps Deps, client *store.Client, g *store.Grant, a tokens.Authorization) authContext {
	out := authContext{
		ACR:                  a.ACR,
		AMR:                  a.AMR,
		AuthorizationDetails: a.AuthorizationDetails,
		EncodedClaims:        a.Claims,
	}
	out.AuthTime = tokens.UnixOrZero(a.AuthTime)
	if deps.ClaimsParameterEnabled {
		if g != nil && g.ClientID != client.ID {
			g = nil
		}
		rule := claimsconsent.Rule{Custom: deps.CustomScopeClaims, Scopes: deps.Scopes}
		out.Claims = rule.Held(rule.Permitted(authorize.DecodeClaimsFromGrant(a.Claims), client), g)
	}
	return out
}

// codeAuthContext resolves the per-authorization state of a redeemed
// code: what the code recorded at issuance, with the grant consulted only
// for a code written without it. A grant that cannot be read is an error:
// the code's own state is only ever narrowed by it, never trusted in its place.
func codeAuthContext(ctx context.Context, deps Deps, client *store.Client, exchanged *authcode.Exchanged) (authContext, error) {
	own := tokens.Authorization{
		AuthTime:             exchanged.AuthTime,
		ACR:                  exchanged.ACR,
		AMR:                  exchanged.AMR,
		AuthorizationDetails: exchanged.AuthorizationDetails,
		Claims:               exchanged.Claims,
	}
	g, err := findGrant(ctx, deps, exchanged.GrantID)
	if err != nil {
		return authContext{}, err
	}
	return authContextOf(deps, client, g, tokens.ResolveAuthorization(own, exchanged.AuthorizationRecorded, g, exchanged.ClientID)), nil
}

// findGrant reads the grant grantID names; see [tokens.FindGrant].
func findGrant(ctx context.Context, deps Deps, grantID string) (*store.Grant, error) {
	return tokens.FindGrant(ctx, deps.Grants, grantID)
}

// projectIDTokenClaims walks the grant's id_token "claims" payload
// (OIDC Core 1.0 §5.5) and returns the non-standard claims map the
// id_token issuer feeds into [tokens.IDTokenClaims.Extra]. The user
// store is the source of truth for values; claims with no stored
// value or that fail the spec's "value" / "values" constraint are
// silently omitted, matching the project's "omit on absent" stance.
//
// Names resolve against [userclaims.Source], the same claim source
// /userinfo resolves against, so a §5.5 request naming a claim in both
// objects is answered identically in both — including the claims the
// library synthesises from [store.User]'s own columns rather than from
// its Claims map.
//
// source is the [userclaims.Source] projection of the record
// [lookupLiveSubject] resolved before the mint. The function returns nil
// for an empty request so the caller can guard the Extra assignment with
// a simple non-nil check.
func projectIDTokenClaims(source map[string]any, req *authorize.ClaimsRequest) map[string]any {
	if req == nil || len(req.IDToken) == 0 {
		return nil
	}
	out := map[string]any{}
	for name, spec := range req.IDToken {
		if tokens.IsIDTokenReservedClaim(name) {
			// Standard id_token claims are issued by the library
			// itself; the projector never overwrites them. The
			// "acr" claim in particular is delegated to the
			// ACR policy seam; here we ignore it.
			continue
		}
		v, ok := source[name]
		if !ok {
			continue
		}
		if !spec.Allows(v) {
			continue
		}
		out[name] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// idTokenExtraClaims assembles [tokens.IDTokenClaims.Extra]: the §5.5
// "claims" projection plus, for the scopes configured through
// Deps.IDTokenScopeClaims that responseScope carries, the claims those
// scopes release at /userinfo. A name the "claims" parameter requests is
// decided by that request alone, so a failed value / values constraint
// is not overridden from the scope side. A nil user yields nil.
func idTokenExtraClaims(deps Deps, user *store.User, responseScope []string, req *authorize.ClaimsRequest) map[string]any {
	if user == nil {
		return nil
	}
	scopes := idTokenClaimScopes(deps.IDTokenScopeClaims, responseScope)
	if (req == nil || len(req.IDToken) == 0) && len(scopes) == 0 {
		return nil
	}
	source := userclaims.Source(user)
	out := projectIDTokenClaims(source, req)
	if len(scopes) == 0 {
		return out
	}
	for name := range userclaims.ScopeClaimNames(scopes, deps.CustomScopeClaims) {
		if tokens.IsIDTokenReservedClaim(name) || claimsRequestNames(req, name) {
			continue
		}
		if v, ok := source[name]; ok {
			if out == nil {
				out = map[string]any{}
			}
			out[name] = v
		}
	}
	return out
}

// idTokenClaimScopes returns the scopes of responseScope that are configured
// to release their claims into the ID Token.
func idTokenClaimScopes(configured, responseScope []string) []string {
	var scopes []string
	for _, s := range responseScope {
		if slices.Contains(configured, s) {
			scopes = append(scopes, s)
		}
	}
	return scopes
}

// claimsRequestNames reports whether the "claims" parameter's id_token
// member names claim.
func claimsRequestNames(req *authorize.ClaimsRequest, claim string) bool {
	if req == nil {
		return false
	}
	_, named := req.IDToken[claim]
	return named
}
