package tokenexchange

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/customgrant"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/jsontext"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/resourceindicator"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// reservedClaims are the protocol-managed names a handler-supplied
// ExtraClaims map MUST NOT carry: every claim the OP signs itself on
// either the id_token or the access token the extras ride on, plus act
// and cnf. The token-exchange handler builds its own act chain and cnf
// binding; an embedder-injected act or cnf would otherwise undermine the
// chain's structural unforgeability and the RFC 9449 / RFC 8705
// sender-constraint pin.
//
//nolint:gochecknoglobals // closed catalog; immutable.
var reservedClaims = func() map[string]struct{} {
	out := tokens.IDTokenReservedClaims()
	maps.Copy(out, tokens.AccessTokenReservedClaims())
	out["act"] = struct{}{}
	out["cnf"] = struct{}{}
	return out
}()

// Config bundles the dependencies the handler needs. The op-side
// adapter constructs the value once at provider build time.
type Config struct {
	// Policy is the embedder-supplied admission hook for access-token
	// exchange. At least one of Policy and IDJAGPolicy is required; with
	// Policy nil, a request for an access token is invalid_request.
	Policy PolicyFunc

	// IDJAGPolicy admits requested_token_type [TokenTypeIDJAG]. Nil
	// leaves that type unsupported (invalid_request).
	IDJAGPolicy IDJAGPolicyFunc

	// Issuer is the OP issuer URL. The handler uses it both as the
	// pin against subject_token / actor_token "iss" claims (external-
	// issuer rejection) and as the value the issued token will carry.
	Issuer string

	// Keys is the OP signing key set. The handler uses the public
	// material to verify subject_token / actor_token JWS shapes.
	Keys *keys.Set

	// AccessTokens is the JWT access-token registry. When non-nil the
	// lookup path consults it to reject revoked JTIs even when the
	// JWS verifies cleanly.
	AccessTokens store.AccessTokenRegistry

	// GrantRevocations is the grant-tombstone store consulted when
	// RevocationStrategy is RevocationStrategyGrantTombstone. When nil,
	// the lookup path falls back to the JTI registry for the legacy
	// migration window.
	GrantRevocations store.GrantRevocationStore

	// RevocationStrategy selects how JWT access-token revocation is
	// checked for subject_token / actor_token lookup.
	RevocationStrategy store.AccessTokenRevocationStrategy

	// OpaqueAccessTokens is the opaque AT substore. When non-nil the
	// lookup path falls back onto it for subject_token values that do
	// not parse as a JWS.
	OpaqueAccessTokens store.OpaqueAccessTokenStore

	// Grants is the persisted-consent substore. It is the scope source
	// for an id_token subject_token, which carries no scope claim of
	// its own, and the revocation gate on that path. A nil value leaves
	// id_token subject tokens unexchangeable; access-token and JWT
	// subject tokens are unaffected.
	Grants store.GrantStore

	// Clients is the read-only client registry. The lookup path uses it
	// to reject a subject_token whose client has been deleted; a
	// deletion leaves no grant IDs to tombstone and a client_credentials
	// token has no grant at all, so the client_id claim is the only
	// handle either case shares. A nil value disables that check.
	Clients store.ClientStore

	// SubjectProjector converts the OP-internal subject an opaque
	// subject_token records into the per-client public subject, the
	// value a JWT subject_token for the same grant already carries in
	// "sub". Nil means the recorded subject is already public.
	SubjectProjector func(ctx context.Context, raw string, client *store.Client) (string, error)

	// Audit is the structured audit-event sink.
	Audit audit.Emitter

	// Clock supplies the wall-clock reading; nil falls back to the
	// system clock through internal/timex.SystemClock.
	Clock interface{ Now() time.Time }

	// MaxAccessTTL is the global access-token cap the handler applies
	// to the issued token's lifetime alongside the subject-token
	// remaining and handler-requested bounds.
	MaxAccessTTL time.Duration

	// Leeway is the tolerance applied when a subject_token or actor_token
	// states an iat or nbf ahead of the clock. Zero falls back to
	// [tokens.DefaultLeeway]. It never applies to exp: this OP issued the
	// token, and accepting it later would let the derived one outlive it.
	Leeway time.Duration
}

// Handler is the customgrant.Handler implementation. It is
// constructed by [New]; the zero value is not usable.
type Handler struct {
	policy             PolicyFunc
	idjagPolicy        IDJAGPolicyFunc
	issuer             string
	keys               *keys.Set
	accessTokens       store.AccessTokenRegistry
	grantRevocations   store.GrantRevocationStore
	revocationStrategy store.AccessTokenRevocationStrategy
	opaqueAccessTokens store.OpaqueAccessTokenStore
	grants             store.GrantStore
	clients            store.ClientStore
	subjectProjector   func(ctx context.Context, raw string, client *store.Client) (string, error)
	audit              audit.Emitter
	clock              interface{ Now() time.Time }
	maxAccessTTL       time.Duration
	leeway             time.Duration
}

// New constructs a Handler from cfg. Construction-time invariants
// surface here: neither policy set yields an error so the op layer can
// fail op.New rather than panic at request time.
func New(cfg Config) (*Handler, error) {
	if cfg.Policy == nil && cfg.IDJAGPolicy == nil {
		return nil, errors.New("tokenexchange: nil policy")
	}
	if cfg.Keys == nil {
		return nil, errors.New("tokenexchange: nil keyset")
	}
	if cfg.Issuer == "" {
		return nil, errors.New("tokenexchange: empty issuer")
	}
	leeway := cfg.Leeway
	if leeway <= 0 {
		leeway = tokens.DefaultLeeway
	}
	return &Handler{
		policy:             cfg.Policy,
		idjagPolicy:        cfg.IDJAGPolicy,
		issuer:             cfg.Issuer,
		keys:               cfg.Keys,
		accessTokens:       cfg.AccessTokens,
		grantRevocations:   cfg.GrantRevocations,
		revocationStrategy: cfg.RevocationStrategy,
		opaqueAccessTokens: cfg.OpaqueAccessTokens,
		grants:             cfg.Grants,
		clients:            cfg.Clients,
		subjectProjector:   cfg.SubjectProjector,
		audit:              cfg.Audit,
		clock:              cfg.Clock,
		maxAccessTTL:       cfg.MaxAccessTTL,
		leeway:             leeway,
	}, nil
}

// now returns the current wall-clock reading.
func (h *Handler) now() time.Time {
	return timex.OrSystem(h.clock).Now()
}

// Name implements customgrant.Handler.
func (h *Handler) Name() string { return GrantType }

// ParamPolicy implements customgrant.Handler. The token-exchange
// parameter set comes from RFC 8693 §2.1; only audience and resource
// admit duplicates because every other parameter is single-valued
// (and several are credential-shaped).
func (h *Handler) ParamPolicy() customgrant.ParamPolicy {
	return customgrant.ParamPolicy{
		Allowed: []string{
			"subject_token",
			"subject_token_type",
			"actor_token",
			"actor_token_type",
			"requested_token_type",
			"audience",
			"resource",
		},
		DupesAllowed: []string{"audience", "resource"},
	}
}

// Handle implements customgrant.Handler. The function orchestrates
// the full state machine documented in the package doc; the heavy
// lifting lives in the helpers below so each phase stays focused.
func (h *Handler) Handle(ctx context.Context, req customgrant.Request) (customgrant.Response, error) {
	h.emitRequestedAudit(ctx, req)
	requested, err := requestedTokenType(req.Form)
	if err != nil {
		return customgrant.Response{}, err
	}
	if requested == TokenTypeIDJAG {
		if h.idjagPolicy == nil {
			return customgrant.Response{}, invalidRequest("requested_token_type is not supported")
		}
		return h.handleIDJAG(ctx, req)
	}
	if h.policy == nil {
		return customgrant.Response{}, invalidRequest("requested_token_type must be " + TokenTypeIDJAG)
	}
	subjectView, actorView, err := h.parseAndVerify(ctx, req)
	if err != nil {
		return customgrant.Response{}, err
	}
	actChain, err := h.boundedActChain(ctx, req.Client, subjectView, actorView)
	if err != nil {
		return customgrant.Response{}, err
	}
	lineage, err := h.grantLineage(ctx, req.Client, subjectView)
	if err != nil {
		return customgrant.Response{}, err
	}
	requestedAudience := computeRequestedAudience(req.Form, subjectView)
	requestedScope, err := h.resolveRequestedScope(ctx, req, subjectView)
	if err != nil {
		return customgrant.Response{}, err
	}
	if err := h.enforceScopeAudience(ctx, req.Client, subjectView, requestedScope, requestedAudience); err != nil {
		return customgrant.Response{}, err
	}
	decision, err := h.policy(ctx, RequestView{
		Client:            req.Client,
		Subject:           subjectView.Subject,
		SubjectToken:      subjectView,
		Actor:             actorSubOf(actorView),
		ActorToken:        actorView,
		RequestedAudience: requestedAudience,
		RequestedScope:    requestedScope,
		DPoPJKT:           req.DPoPJKT,
		DPoPJTI:           req.DPoPJTI,
		MTLSCert:          req.MTLSCert,
	})
	if err != nil {
		return customgrant.Response{}, h.translatePolicyErr(ctx, req.Client, subjectView.Subject, err)
	}
	resp, err := h.buildResponse(ctx, req, subjectView, actorView, actChain, requestedScope, requestedAudience, decision)
	if err != nil {
		return customgrant.Response{}, err
	}
	if lineage != nil {
		resp.GrantID, resp.GrantSubject, resp.GrantIssuedAt = lineage.ID, lineage.Subject, subjectView.IssuedAt
	}
	return resp, nil
}

// grantLineage returns the persisted grant the subject_token was issued
// under, so the exchanged credentials join its revocation lineage and
// its subject's liveness check. A token that names no grant record — a
// client_credentials token, or one minted by an embedder custom grant —
// has no end user behind it and yields nil. A grant store that cannot
// answer, or answers with another grant, refuses the exchange rather than
// issue outside the lineage.
func (h *Handler) grantLineage(ctx context.Context, client *store.Client, subjectView TokenView) (*store.Grant, error) {
	if subjectView.GrantID == "" || h.grants == nil {
		return nil, nil //nolint:nilnil // no lineage to join
	}
	grant, err := h.grants.Find(ctx, subjectView.GrantID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && grant == nil) {
		return nil, nil //nolint:nilnil // no lineage to join
	}
	if err == nil {
		err = lookup.Verify(grant, subjectView.GrantID, tokens.GrantID)
	}
	if err != nil {
		h.emit(ctx, auditSubjectTokenRegistryError, audit.LevelWarn,
			"token-exchange rejected: subject_token grant lookup failed",
			customgrant.ClientIDOf(client), "",
			map[string]any{"reason": reasonStoreError, "is_subject": true}, err)
		return nil, serverError(audit.Logged(err, audit.LevelWarn))
	}
	if !identifier.Acceptable(grant.Subject) {
		h.emit(ctx, auditSubjectTokenInvalid, audit.LevelInfo,
			"token-exchange rejected: the subject_token's grant names an unusable subject",
			customgrant.ClientIDOf(client), "",
			map[string]any{"reason": reasonSubjectUnusable, "is_subject": true}, nil)
		return nil, invalidGrant("token failed verification")
	}
	return grant, nil
}

// boundedActChain builds the act chain the issued token will carry and
// enforces [MaxActChainDepth] on it before the policy runs.
func (h *Handler) boundedActChain(ctx context.Context, client *store.Client, subjectView TokenView, actorView *TokenView) (map[string]any, error) {
	actChain, depth := buildActChain(subjectView, actorView, customgrant.ClientIDOf(client))
	if depth > MaxActChainDepth {
		h.emit(ctx, auditActChainTooDeep, audit.LevelWarn,
			"token-exchange rejected: act chain exceeds maximum depth",
			customgrant.ClientIDOf(client), subjectView.Subject,
			map[string]any{"depth": depth, "max": MaxActChainDepth}, nil)
		return nil, invalidGrant("act chain depth exceeds the maximum permitted")
	}
	return actChain, nil
}

// parseAndVerify executes the structural validation and token lookup
// phase. Steps 1-7 of the state machine — form-shape checks, token
// verification, actor/subject distinctness — collapse to one helper
// the orchestrator can call before any audience or scope work begins.
func (h *Handler) parseAndVerify(ctx context.Context, req customgrant.Request) (TokenView, *TokenView, error) {
	subjectRaw, err := requireFormSingle(req.Form, "subject_token")
	if err != nil {
		return TokenView{}, nil, err
	}
	subjectType, err := requireFormSingle(req.Form, "subject_token_type")
	if err != nil {
		return TokenView{}, nil, err
	}
	if !knownTokenType(subjectType) {
		return TokenView{}, nil, invalidRequest("subject_token_type is not recognised")
	}
	actorRaw, actorType, err := extractActorToken(req.Form)
	if err != nil {
		return TokenView{}, nil, err
	}
	subjectResult, err := h.lookupToken(ctx, subjectRaw, subjectType)
	if err != nil {
		return TokenView{}, nil, h.translateLookupErr(ctx, req.Client, err, subjectResult, true)
	}
	subjectView := subjectResult.view
	if err := h.requireBoundToCaller(ctx, req, subjectView, true); err != nil {
		return TokenView{}, nil, err
	}
	var actorView *TokenView
	if actorRaw != "" {
		actorResult, aerr := h.lookupToken(ctx, actorRaw, actorType)
		if aerr != nil {
			return TokenView{}, nil, h.translateLookupErr(ctx, req.Client, aerr, actorResult, false)
		}
		v := actorResult.view
		if err := h.requireBoundToCaller(ctx, req, v, false); err != nil {
			return TokenView{}, nil, err
		}
		actorView = &v
	}
	if actorView != nil && actorView.Subject == subjectView.Subject {
		h.emit(ctx, auditActorEqualsSubject, audit.LevelInfo,
			"token-exchange rejected: actor equals subject",
			customgrant.ClientIDOf(req.Client), subjectView.Subject, nil, nil)
		return TokenView{}, nil, invalidRequest("actor_token resolves to the same subject as subject_token")
	}
	return subjectView, actorView, nil
}

// requireBoundToCaller refuses a verified token that was issued to another
// client or whose sender constraint the request does not prove, and audits
// the refusal: the token itself is valid, so this is the only record that
// somebody else presented it.
func (h *Handler) requireBoundToCaller(ctx context.Context, req customgrant.Request, tok TokenView, isSubject bool) error {
	reason := "audience_mismatch"
	err := requireIDTokenAudience(req.Client.ID, tok)
	if err == nil {
		reason = "sender_constraint_mismatch"
		err = requireMatchingSenderConstraint(req, tok)
	}
	if err == nil {
		return nil
	}
	h.emit(ctx, auditSubjectTokenInvalid, audit.LevelInfo,
		"token-exchange rejected: token is not bound to the caller",
		customgrant.ClientIDOf(req.Client), "",
		map[string]any{"reason": reason, "is_subject": isSubject}, nil)
	return err
}

// resolveRequestedScope returns the scope set the policy will see. The
// dispatcher pre-parses the form's "scope" field onto
// [customgrant.Request.RequestedScope]; an explicit request exceeding the
// client's registered scopes is invalid_scope, while an omitted one falls
// back to the subject_token's scope (RFC 8693 §2.1) narrowed to the
// registration, since that default is not something the client asked for.
func (h *Handler) resolveRequestedScope(ctx context.Context, req customgrant.Request, subjectView TokenView) ([]string, error) {
	if len(req.RequestedScope) == 0 {
		return intersectScope(subjectView.Scope, req.Client.Scopes), nil
	}
	if !oidcscope.Subset(req.RequestedScope, req.Client.Scopes) {
		h.emit(ctx, auditScopeInflationBlocked, audit.LevelWarn,
			"token-exchange rejected: requested scope exceeds the client's registered scopes",
			customgrant.ClientIDOf(req.Client), subjectView.Subject,
			map[string]any{
				"requested":  slices.Clone(req.RequestedScope),
				"registered": slices.Clone(req.Client.Scopes),
			}, nil)
		return nil, invalidScope("requested scope exceeds the client's registered scopes")
	}
	return slices.Clone(req.RequestedScope), nil
}

// emitRequestedAudit fires the entry-side audit event before any gate
// runs, so the audit stream records every attempt that reached the
// handler — including the ones rejected during structural validation
// and token lookup (an unrecognised subject_token_type, an id_token
// whose "aud" names another client, a sender-constraint mismatch).
// Those rejections would otherwise be invisible, and an operator
// reading "exchange rejection rate" could not tell a request that was
// never made from one refused before the instrumentation.
//
// The record therefore carries only what the request itself states: the
// authenticated client and the audience / scope it asked for. The
// resolved subject is not known yet and rides on the terminal events
// ([auditGranted] and the failure-class events) instead.
func (h *Handler) emitRequestedAudit(ctx context.Context, req customgrant.Request) {
	h.emit(ctx, auditRequested, audit.LevelInfo,
		"token-exchange requested",
		customgrant.ClientIDOf(req.Client), "",
		map[string]any{
			"requested_audience": computeRequestedAudience(req.Form, TokenView{}),
			"requested_scope":    append([]string(nil), req.RequestedScope...),
		}, nil)
}

// enforceScopeAudience runs the cross-cutting downscope checks that
// every exchange must clear regardless of the policy decision: scope
// must subset the subject_token's scope, audience must subset the
// client's registered resources.
func (h *Handler) enforceScopeAudience(ctx context.Context, client *store.Client, subjectView TokenView, requestedScope, requestedAudience []string) error {
	if !oidcscope.Subset(requestedScope, subjectView.Scope) {
		h.emit(ctx, auditScopeInflationBlocked, audit.LevelWarn,
			"token-exchange rejected: requested scope inflates beyond subject_token",
			customgrant.ClientIDOf(client), subjectView.Subject,
			map[string]any{
				"requested": requestedScope,
				"original":  subjectView.Scope,
			}, nil)
		return invalidScope("requested scope exceeds the subject_token's scope")
	}
	if !audienceAllowed(requestedAudience, client) {
		h.emit(ctx, auditAudienceBlocked, audit.LevelWarn,
			"token-exchange rejected: requested audience not in client allowlist",
			customgrant.ClientIDOf(client), subjectView.Subject,
			map[string]any{
				"requested": requestedAudience,
				"allowed":   append([]string(nil), client.Resources...),
			}, nil)
		return invalidTarget("requested audience contains entries the client is not authorized for")
	}
	return nil
}

// buildResponse executes the post-policy phase: decision merge, scope
// gate, TTL cap, response shape. Errors from the empty-scope and
// subset gates ride through here so the orchestrator can return them
// as wire errors.
func (h *Handler) buildResponse(ctx context.Context, req customgrant.Request, subjectView TokenView, actorView *TokenView, actChain map[string]any, requestedScope, requestedAudience []string, decision *Decision) (customgrant.Response, error) {
	grantedScope, grantedAudience, grantedTTL, issueIDToken, issueRefresh, extraClaims := applyDecision(
		decision, requestedScope, requestedAudience, subjectView.Type == TokenTypeIDToken,
	)
	if len(grantedScope) == 0 {
		h.emit(ctx, auditEmptyScopeRejected, audit.LevelWarn,
			"token-exchange rejected: empty scope after downscope",
			customgrant.ClientIDOf(req.Client), subjectView.Subject, nil, nil)
		return customgrant.Response{}, invalidScope("granted scope cannot be empty")
	}
	extraClaims, err := jsontext.FixEncoded(filterReservedClaims(extraClaims))
	if err != nil {
		const reason = "extra_claims_unusable"
		err = fmt.Errorf("%s: %w", reason, err)
		h.emit(ctx, auditPolicyError, audit.LevelError, "token-exchange policy returned an unusable decision",
			customgrant.ClientIDOf(req.Client), subjectView.Subject, map[string]any{"cause": reason}, err)
		return customgrant.Response{}, serverError(audit.Logged(err, audit.LevelError))
	}
	// RFC 8693 §2.1 — a policy decision may only narrow, never broaden.
	// The granted scope MUST remain a subset of the subject-bounded
	// requested scope and the granted audience MUST remain a subset of
	// the RFC 8707-normalised requested audience; a policy that returns
	// a broader set is a privilege escalation and is rejected here.
	if !oidcscope.Subset(grantedScope, requestedScope) {
		h.emit(ctx, auditScopeInflationBlocked, audit.LevelWarn,
			"token-exchange rejected: policy granted scope inflates beyond requested scope",
			customgrant.ClientIDOf(req.Client), subjectView.Subject,
			map[string]any{
				"granted":   grantedScope,
				"requested": requestedScope,
			}, nil)
		return customgrant.Response{}, invalidScope("granted scope exceeds the requested scope")
	}
	if !resourceindicator.SubsetLabel(grantedAudience, requestedAudience) {
		h.emit(ctx, auditAudienceBlocked, audit.LevelWarn,
			"token-exchange rejected: policy granted audience inflates beyond requested audience",
			customgrant.ClientIDOf(req.Client), subjectView.Subject,
			map[string]any{
				"granted":   grantedAudience,
				"requested": requestedAudience,
			}, nil)
		return customgrant.Response{}, invalidTarget("granted audience exceeds the requested audience")
	}
	ttl, ttlReason := h.computeTTL(grantedTTL, subjectView.ExpiresAt)
	if ttlReason == ttlReasonSubjectRemaining && ttl < time.Second {
		h.emit(ctx, auditSubjectTokenInvalid, audit.LevelInfo,
			"token-exchange rejected: subject_token has less than a second left",
			customgrant.ClientIDOf(req.Client), "",
			map[string]any{"reason": reasonExpired, "is_subject": true}, nil)
		return customgrant.Response{}, invalidGrant("subject_token has no usable remaining lifetime")
	}
	if ttlReason != "" {
		h.emit(ctx, auditTTLCapped, audit.LevelInfo,
			"token-exchange TTL capped",
			customgrant.ClientIDOf(req.Client), subjectView.Subject,
			map[string]any{
				"requested": grantedTTL.Seconds(),
				"granted":   ttl.Seconds(),
				"reason":    ttlReason,
			}, nil)
	}
	if actorView == nil && req.Client.ID == subjectView.ClientID {
		h.emit(ctx, auditSelfExchange, audit.LevelInfo,
			"token-exchange self-exchange detected",
			customgrant.ClientIDOf(req.Client), subjectView.Subject,
			map[string]any{"audience": grantedAudience}, nil)
	}
	resp := h.assembleResponse(req, subjectView, grantedScope, grantedAudience, ttl, actChain, extraClaims, issueIDToken)
	// The handler signals refresh intent only; the OP mints and persists
	// the refresh token on the shared custom-grant path so it rides the
	// rotation / replay-cascade / cnf-binding lineage.
	resp.IssueRefreshToken = issueRefresh
	// The outcome events wait for the wire layer: the dispatcher and the
	// issuance step can still refuse the response this handler built.
	clientID, subject, actor := customgrant.ClientIDOf(req.Client), subjectView.Subject, actorSubOf(actorView)
	depth := depthOfAct(actChain)
	resp.OnIssued = func(ctx context.Context, refreshIssued bool) {
		if refreshIssued {
			h.emit(ctx, auditRefreshIssued, audit.LevelInfo,
				"token-exchange refresh token issued",
				clientID, subject,
				map[string]any{
					"actor":    actor,
					"audience": grantedAudience,
				}, nil)
		}
		h.emit(ctx, auditGranted, audit.LevelInfo,
			"token-exchange granted",
			clientID, subject,
			map[string]any{
				"actor":            actor,
				"granted_audience": grantedAudience,
				"granted_scope":    grantedScope,
				"ttl_seconds":      int64(ttl.Seconds()),
				"act_chain_depth":  depth,
			}, nil)
	}
	return resp, nil
}

// assembleResponse builds the customgrant.Response shape with the
// BoundAccessToken bundle the dispatcher stamps cnf onto, plus the
// optional id_token claim merge so the OP-built act chain rides on
// both tokens regardless of which the resource server inspects.
func (h *Handler) assembleResponse(req customgrant.Request, subjectView TokenView, grantedScope, grantedAudience []string, ttl time.Duration, actChain, extraClaims map[string]any, issueIDToken bool) customgrant.Response {
	filtered := filterReservedClaims(extraClaims)
	idClaims := maps.Clone(filtered)
	mergedExtras := filtered
	if actChain != nil {
		mergedExtras["act"] = actChain
	}
	boundAud := append([]string(nil), grantedAudience...)
	if len(boundAud) == 0 {
		boundAud = []string{req.Client.ID}
	}
	resp := customgrant.Response{
		BoundAccessToken: &customgrant.BoundAccessToken{
			Subject:     subjectView.Subject,
			Audience:    boundAud,
			TTL:         ttl,
			NotAfter:    subjectView.ExpiresAt,
			ExtraClaims: mergedExtras,
		},
		AccessTokenTTL:  ttl,
		Subject:         subjectView.Subject,
		Scope:           append([]string(nil), grantedScope...),
		Audience:        append([]string(nil), grantedAudience...),
		IssuedTokenType: TokenTypeAccessToken,
		// The resolved policy decision rides onto the response so the
		// wire layer withholds the id_token whenever the policy did.
		// Without it an exchange that declined the token would still
		// emit one off the granted scope alone — and that token would
		// carry neither the act chain nor the cnf binding assembled
		// below, handing the caller a delegated identity laundered of
		// its delegation record and of its proof-of-possession pin.
		IssueIDToken: issueIDToken,
	}
	if issueIDToken && oidcscope.ContainsOpenID(grantedScope) {
		// The subject token's own auth_time: an exchange is not an authentication.
		resp.AuthTime = subjectView.AuthTime
		if actChain != nil {
			idClaims["act"] = actChain
		}
		// RFC 9449 §6.1 / RFC 8705 §3 — when the request is sender-
		// constrained the issued id_token MUST carry the same cnf
		// claim the access_token does, so a resource server that
		// validates id_token-side proof-of-possession sees the matching
		// key. The wire layer stamps cnf onto the access_token
		// automatically (tokenBinding.confirmation); the id_token claim
		// map is owned by the handler so we mirror the rule here.
		if cnf := buildCnfClaim(req); cnf != nil {
			idClaims["cnf"] = cnf
		}
		resp.ExtraClaims = idClaims
	}
	return resp
}

// translateLookupErr maps a [Handler.lookupToken] error onto its audit event
// and wire error. A token that was judged and refused is invalid_grant,
// whatever the reason. One the OP could not judge is a server_error: the
// client may hold a good token and must not discard it.
func (h *Handler) translateLookupErr(ctx context.Context, client *store.Client, err error, result lookupResult, isSubject bool) error {
	role := "subject_token"
	if !isSubject {
		role = "actor_token"
	}
	extras := map[string]any{"reason": result.reason, "is_subject": isSubject}
	switch {
	case errors.Is(err, errExternalIssuer):
		event := auditSubjectTokenExternal
		if !isSubject {
			event = auditActorTokenExternal
		}
		h.emit(ctx, event, audit.LevelInfo, "token-exchange rejected: "+role+" issued by external issuer",
			customgrant.ClientIDOf(client), "",
			map[string]any{"detected_issuer": result.reason}, nil)
		return invalidGrant("token issuer not recognised")
	case errors.Is(err, errTokenNotJudged):
		if !endpointsupport.CallerLeft(ctx, err) {
			h.emit(ctx, auditSubjectTokenRegistryError, audit.LevelWarn,
				"token-exchange rejected: "+role+" could not be judged",
				customgrant.ClientIDOf(client), "", extras, err)
			err = audit.Logged(err, audit.LevelWarn)
		}
		return serverError(err)
	case errors.Is(err, errTokenInvalid):
		h.emit(ctx, auditSubjectTokenInvalid, audit.LevelInfo,
			"token-exchange rejected: "+role+" failed verification",
			customgrant.ClientIDOf(client), "", extras, nil)
	}
	return invalidGrant("token failed verification")
}

// translatePolicyErr handles the two policy-error paths: a typed op
// error rides through verbatim (caller decides the wire shape), a
// generic Go error collapses to invalid_grant. The first is a denial unless
// its code says that the policy itself failed. The events carry no error text
// but the description of a denial, which the client is given too.
func (h *Handler) translatePolicyErr(ctx context.Context, client *store.Client, subject string, err error) error {
	code := opErrorCode(err)
	if code != "" && !isFaultCode(code) {
		h.emit(ctx, auditPolicyDenied, audit.LevelInfo,
			"token-exchange policy denied",
			customgrant.ClientIDOf(client), subject,
			map[string]any{"error_code": httpx.EchoValue(code), "reason": wireDescription(err)}, nil)
		return err
	}
	err = h.emitPolicyFailed(ctx, "token-exchange policy error", customgrant.ClientIDOf(client), subject, err)
	if code != "" {
		return err
	}
	return invalidGrant("token-exchange policy denied the request")
}

// ttlReasonSubjectRemaining is the cap reason of a lifetime bounded by the
// subject_token's own expiry.
const ttlReasonSubjectRemaining = "subject_token_remaining"

// computeTTL returns the bounded TTL alongside the cap reason (empty
// when no cap applied). A derived token never outlives its source, so the
// result has no floor: it is below one second when the subject_token ran
// out, or nearly did, while the request was processed.
func (h *Handler) computeTTL(requested time.Duration, subjectExpiresAt time.Time) (time.Duration, string) {
	now := h.now()
	if requested <= 0 {
		requested = h.maxAccessTTL
	}
	out := requested
	reason := ""
	subjRemaining := subjectExpiresAt.Sub(now)
	if out <= 0 || subjRemaining < out {
		out = subjRemaining
		reason = ttlReasonSubjectRemaining
	}
	if h.maxAccessTTL > 0 && out > h.maxAccessTTL {
		out = h.maxAccessTTL
		reason = "global_ceiling"
	}
	if requested > 0 && out < requested && reason == "" {
		reason = "handler_request"
	}
	return out, reason
}

// requestedTokenType returns the requested_token_type value: empty when
// absent, otherwise access_token or id-jag. Any other value, or a
// repeated one, is invalid_request.
func requestedTokenType(form map[string][]string) (string, error) {
	values, ok := form["requested_token_type"]
	if !ok || len(values) == 0 {
		return "", nil
	}
	if len(values) > 1 {
		return "", invalidRequest("requested_token_type must be a single value")
	}
	switch values[0] {
	case "", TokenTypeAccessToken, TokenTypeIDJAG:
		return values[0], nil
	default:
		return "", invalidRequest("requested_token_type is not supported")
	}
}

// requireFormSingle extracts the single-valued form parameter named
// by key; an absent or multi-valued entry yields invalid_request.
func requireFormSingle(form map[string][]string, key string) (string, error) {
	values, ok := form[key]
	if !ok || len(values) == 0 || values[0] == "" {
		return "", invalidRequest(key + " is required")
	}
	if len(values) > 1 {
		return "", invalidRequest(key + " must be a single value")
	}
	return values[0], nil
}

// extractActorToken pulls the actor_token + actor_token_type pair.
// Returns (raw, urn, nil) when both present, ("", "", nil) when both
// absent, or an error when only one is present.
func extractActorToken(form map[string][]string) (string, string, error) {
	rawValues, hasRaw := form["actor_token"]
	typeValues, hasType := form["actor_token_type"]
	if !hasRaw && !hasType {
		return "", "", nil
	}
	if hasRaw && !hasType {
		return "", "", invalidRequest("actor_token requires actor_token_type")
	}
	if !hasRaw && hasType {
		return "", "", invalidRequest("actor_token_type without actor_token")
	}
	if len(rawValues) != 1 || rawValues[0] == "" {
		return "", "", invalidRequest("actor_token must be a single non-empty value")
	}
	if len(typeValues) != 1 || typeValues[0] == "" {
		return "", "", invalidRequest("actor_token_type must be a single non-empty value")
	}
	if !knownTokenType(typeValues[0]) {
		return "", "", invalidRequest("actor_token_type is not recognised")
	}
	return rawValues[0], typeValues[0], nil
}

// knownTokenType reports whether urn names a token type the handler
// accepts.
func knownTokenType(urn string) bool {
	switch urn {
	case TokenTypeAccessToken, TokenTypeJWT, TokenTypeIDToken:
		return true
	default:
		return false
	}
}

// computeRequestedAudience folds the audience and resource form
// values together, normalises each through
// [resourceindicator.NormalizeLabel], and de-duplicates. Falls back to
// the subject_token's audience (already normalised by the lookup) when the request omits
// both parameters so downstream comparisons see a single canonical
// form.
func computeRequestedAudience(form map[string][]string, subject TokenView) []string {
	out := make([]string, 0, 4)
	for _, v := range form["audience"] {
		if v != "" {
			out = append(out, resourceindicator.NormalizeLabel(v))
		}
	}
	for _, v := range form["resource"] {
		if v != "" {
			out = append(out, resourceindicator.NormalizeLabel(v))
		}
	}
	if len(out) > 0 {
		return authorize.DedupePreserve(out)
	}
	// subject.Audience was normalised when the lookup built the view.
	return authorize.DedupePreserve(subject.Audience)
}

// applyDecision merges the policy decision over the OP defaults.
func applyDecision(d *Decision, requestedScope, requestedAudience []string, defaultIssueIDToken bool) (
	[]string, []string, time.Duration, bool, bool, map[string]any,
) {
	scope := append([]string(nil), requestedScope...)
	audience := append([]string(nil), requestedAudience...)
	var ttl time.Duration
	issueIDToken := defaultIssueIDToken
	issueRefresh := false
	var extras map[string]any
	if d == nil {
		return scope, audience, ttl, issueIDToken, issueRefresh, extras
	}
	if len(d.GrantedScope) > 0 {
		scope = append([]string(nil), d.GrantedScope...)
	}
	if len(d.GrantedAudience) > 0 {
		audience = append([]string(nil), d.GrantedAudience...)
	}
	if d.GrantedTTL > 0 {
		ttl = d.GrantedTTL
	}
	if d.IssueIDToken != nil {
		issueIDToken = *d.IssueIDToken
	}
	if d.IssueRefreshToken != nil {
		issueRefresh = *d.IssueRefreshToken
	}
	if len(d.ExtraClaims) > 0 {
		extras = maps.Clone(d.ExtraClaims)
	}
	return scope, audience, ttl, issueIDToken, issueRefresh, extras
}

// audienceAllowed reports whether every entry of want appears in the
// client's Resources allowlist, under the OP-wide equality policy
// ([resourceindicator.ContainsLabel]): a client registering
// "https://api.example/" matches a request indicator
// "HTTPS://API.EXAMPLE/", and a value carrying a fragment or userinfo
// matches nothing at all. An empty want vacuously passes; an empty
// client.Resources rejects every non-empty want (clients that want
// token-exchange-issuable audiences MUST register them explicitly).
func audienceAllowed(want []string, client *store.Client) bool {
	if len(want) == 0 {
		return true
	}
	if client == nil || len(client.Resources) == 0 {
		return false
	}
	return resourceindicator.SubsetLabel(want, client.Resources)
}

// filterReservedClaims returns a fresh map carrying every entry of
// extras whose key is not in the reserved set.
func filterReservedClaims(extras map[string]any) map[string]any {
	out := make(map[string]any, len(extras))
	for k, v := range extras {
		if _, reserved := reservedClaims[k]; reserved {
			continue
		}
		out[k] = v
	}
	return out
}

// actorSubOf returns the actor's sub claim or empty when actor is
// nil. Threaded onto every audit event so SOC tooling can pivot
// between the subject and the actor without re-parsing extras.
func actorSubOf(actor *TokenView) string {
	if actor == nil {
		return ""
	}
	return actor.Subject
}

// oauthCoded is the structural interface the public op.Error type
// satisfies. Internal callers detect a typed wire error through this
// shape so the verbatim-preservation seam fires on every embedder
// error that carries an RFC 6749 §5.2 code without importing op/.
type oauthCoded interface {
	OAuthCode() string
}

// causePolicyFailed is the policy_error cause of a policy that returned an
// error in place of a decision.
const causePolicyFailed = "policy_failed"

// wireDescription returns the error_description the client is answered with
// when err carries its own wire shape, or "".
func wireDescription(err error) string {
	var shaped interface{ WriteOAuthError(w http.ResponseWriter) }
	if !errors.As(err, &shaped) {
		return ""
	}
	staged := httpx.NewBufferedWriter(http.StatusOK)
	shaped.WriteOAuthError(staged)
	var body httpx.ErrorBody
	if json.Unmarshal(staged.Body(), &body) != nil {
		return ""
	}
	return body.ErrorDescription
}

// opErrorCode returns the code of an err that satisfies [oauthCoded], or "".
// The check rides on errors.As so a wrapper around the public op.Error keeps
// the verbatim path active.
func opErrorCode(err error) string {
	var coded oauthCoded
	if errors.As(err, &coded) {
		return coded.OAuthCode()
	}
	return ""
}
