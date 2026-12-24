package op

import (
	"context"
	"net/http"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/authorizeendpoint"
	"github.com/libraz/go-oidc-provider/internal/backchannel"
	"github.com/libraz/go-oidc-provider/internal/ciba"
	"github.com/libraz/go-oidc-provider/internal/cibaendpoint"
	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/clientencjwks"
	"github.com/libraz/go-oidc-provider/internal/clone"
	"github.com/libraz/go-oidc-provider/internal/cors"
	"github.com/libraz/go-oidc-provider/internal/csrf"
	"github.com/libraz/go-oidc-provider/internal/devicecodeendpoint"
	"github.com/libraz/go-oidc-provider/internal/discovery"
	"github.com/libraz/go-oidc-provider/internal/dpop"
	"github.com/libraz/go-oidc-provider/internal/endsession"
	"github.com/libraz/go-oidc-provider/internal/grantmgmtendpoint"
	"github.com/libraz/go-oidc-provider/internal/i18n"
	"github.com/libraz/go-oidc-provider/internal/introspectendpoint"
	"github.com/libraz/go-oidc-provider/internal/jar"
	"github.com/libraz/go-oidc-provider/internal/jwks"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/mtls"
	"github.com/libraz/go-oidc-provider/internal/nilcheck"
	"github.com/libraz/go-oidc-provider/internal/parendpoint"
	"github.com/libraz/go-oidc-provider/internal/protectedresource"
	"github.com/libraz/go-oidc-provider/internal/proxy"
	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
	"github.com/libraz/go-oidc-provider/internal/revokeendpoint"
	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
	"github.com/libraz/go-oidc-provider/internal/sector"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/internal/tokenendpoint"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/internal/userinfo"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
)

// buildRouter assembles the [http.ServeMux] that backs [Provider.ServeHTTP].
// It registers the discovery, JWKS, authorize, token, and UserInfo
// handlers, plus the optional endpoints (PAR, introspect, revoke,
// /register, /end_session) gated on the configured features and
// grants.
//
//nolint:gocognit,cyclop // Router construction keeps every protocol mount and dependency boundary visible together.
func buildRouter(cfg *config, keySet *keys.Set, encSet *keys.EncryptionSet, scopes *scoperegistry.Registry, locales *i18n.Resolver, proxyTrust *proxy.Trust) (*routeMux, error) {
	mux := newRouteMux(&cfg.detached)
	buildClientStore(cfg, scopes)
	discoveryInput := buildDiscoveryInput(cfg, scopes, locales)
	if err := discovery.ValidateMTLSEndpointAliases(discoveryInput.Metadata, discoveryInput); err != nil {
		return nil, newConfigurationError("WithDiscoveryMetadata mTLS endpoint aliases do not match enabled endpoints", err)
	}
	doc := discovery.Build(discoveryInput)
	discHandler, err := discovery.Handler(doc)
	if err != nil {
		return nil, newConfigurationError("discovery document failed to marshal", err)
	}
	dpopVerifier, err := buildDPoPVerifier(cfg)
	if err != nil {
		return nil, err
	}
	mtlsVerifier, err := buildMTLSVerifier(cfg)
	if err != nil {
		return nil, err
	}
	clientJWKS, err := buildClientJWKSResolver(cfg)
	if err != nil {
		return nil, err
	}
	assertionVerifiers := buildAssertionVerifiers(cfg, clientJWKS)
	certificateVerifier := buildCertificateVerifier(mtlsVerifier, clientJWKS)
	jarVerifiers, err := buildJARVerifiers(cfg, encSet)
	if err != nil {
		return nil, err
	}
	jwtBearer, err := buildJWTBearerDeps(cfg)
	if err != nil {
		return nil, err
	}
	originAllow, err := buildOriginAllowlist(cfg)
	if err != nil {
		return nil, err
	}
	// Narrower than the CORS allowlist by design — see
	// [buildInteractionOriginAllowlist]. Every browser-facing ceremony
	// reads this one value: the /interaction routes and the /end_session
	// confirmation both enforce it as their CSRF allowlist and run behind
	// the CORS layer built from it, so no origin can be admitted by one
	// layer and refused by the other.
	//
	// A page whose origin is known to the OP only because some client
	// registered it as a redirect_uri belongs on the router-wide CORS
	// allowlist — it calls /token and /userinfo from its callback page —
	// but it is not a ceremony participant. Stamping
	// Access-Control-Allow-Credentials for it here would let it read
	// another client's CSRF token, account list, or logout confirmation
	// out of an in-flight ceremony. Same-site cookies do not stop that: a
	// sibling subdomain is cross-origin but same-site.
	interactionOrigins, err := buildInteractionOriginAllowlist(cfg)
	if err != nil {
		return nil, err
	}
	auditEmitter := cfg.effectiveAuditEmitter()
	publicCORS := cors.NewPublic()
	// Each mount names the methods its handler serves: the preflight refuses
	// any other, and a browser cannot reach a method the preflight refuses.
	strictCORS := cors.NewStrict(originAllow, auditEmitter)
	ceremonyCORS := cors.NewStrict(interactionOrigins, auditEmitter)
	encResolver := buildClientEncryptionResolver(cfg)
	// A nil source (client_credentials-only OP) stays a nil interface so the
	// handlers' no-directory paths apply rather than a guard over nothing.
	var claimUsers store.UserStore
	if users := cfg.effectiveUserStore(); !nilcheck.IsNil(users) {
		claimUsers = newClaimTypeGuard(users, cfg.logger)
	}
	subjectProjector := subjectProjectorFor(cfg)
	if err := mountDiscovery(mux, cfg, publicCORS, discHandler); err != nil {
		return nil, err
	}
	if err := mountProtectedResourceMetadata(mux, cfg, publicCORS); err != nil {
		return nil, err
	}
	mux.Handle(
		protocolEndpointPath(cfg, cfg.endpoints.JWKS),
		publicCORS.Handler(jwks.HandlerWithOptions(keySet, jwks.HandlerOptions{
			RotationActive: cfg.jwksRotationActive,
			EncryptionSet:  encSet,
			Audit:          auditEmitter,
		})),
	)
	mux.Handle(
		protocolEndpointPath(cfg, cfg.endpoints.UserInfo),
		strictCORS.HandlerWithMethods(userinfo.Handler(userinfo.HandlerDeps{
			Keys:              keySet,
			Issuer:            cfg.issuer,
			Clients:           cfg.clientStore(),
			UserStore:         claimUsers,
			Grants:            cfg.substores().Grants(),
			SubjectProjector:  subjectProjector,
			Clock:             cfg.clock,
			CustomScopeClaims: customScopeClaims(cfg.scopes),
			Scopes:            scopes,
			// Gates the §5.5 projection on the response side; the
			// authorize / par parsers read the same accessor.
			ClaimsParameterEnabled: cfg.claimsParameterSupported(),
			DPoP:                   dpopVerifier,
			DPoPNonces:             cfg.dpopNonces, // nil leaves the use_dpop_nonce challenge disabled.
			DPoPHTU:                endpointURLs(cfg, cfg.endpoints.UserInfo, "userinfo_endpoint"),
			MTLS:                   mtlsVerifier,
			AccessTokens:           cfg.substores().AccessTokens(),
			OpaqueAccessTokens:     cfg.substores().OpaqueAccessTokens(),
			GrantRevocations:       cfg.substores().GrantRevocations(),
			RevocationStrategy:     cfg.atRevocation,
			ClientEncJWKs:          encResolver,
			Audit:                  auditEmitter,
		}), http.MethodGet, http.MethodHead, http.MethodPost),
	)
	customGrants, err := buildExtensionDispatcher(cfg, keySet, auditEmitter)
	if err != nil {
		return nil, err
	}
	mux.Handle(
		protocolEndpointPath(cfg, cfg.endpoints.Token),
		strictCORS.HandlerWithMethods(tokenendpoint.Handler(tokenendpoint.Deps{
			Issuer:                         cfg.issuer,
			Clients:                        cfg.clientStore(),
			Codes:                          cfg.substores().AuthorizationCodes(),
			RefreshTokens:                  cfg.substores().RefreshTokens(),
			Transactions:                   transactionalStore(cfg.store),
			Grants:                         cfg.substores().Grants(),
			UserStore:                      claimUsers,
			SubjectProjector:               subjectProjector,
			Keys:                           keySet,
			Clock:                          cfg.clock,
			Scopes:                         scopes,
			AuthorizationDetailTypes:       authorizationDetailRegistry(cfg),
			RestrictDetailLocations:        cfg.restrictDetailLocations(),
			DPoP:                           dpopVerifier,
			DPoPNonces:                     cfg.dpopNonces, // nil leaves the use_dpop_nonce challenge disabled.
			DPoPHTU:                        endpointURLs(cfg, cfg.endpoints.Token, "token_endpoint"),
			MTLS:                           mtlsVerifier,
			AssertionVerifier:              assertionVerifiers.Token,
			CertificateVerifier:            certificateVerifier,
			AccessTokenTTL:                 cfg.accessTokenTTL,
			RefreshTokenTTL:                cfg.refreshTokenTTL,
			RefreshTokenOfflineTTL:         cfg.refreshTokenOfflineTTL,
			RefreshTokenGraceTTL:           cfg.effectiveRefreshGrace(),
			RefreshTokenRotationDisabled:   cfg.refreshTokenRotationDisabled(),
			RefreshRetryEncryptionKeys:     cfg.cookieKeys,
			StrictOfflineAccess:            cfg.strictOfflineAccess,
			OpenIDScopeOptional:            cfg.openIDScopeOptional,
			GrantManagementEnabled:         cfg.grantManagementEnabled,
			ClaimsParameterEnabled:         cfg.claimsParameterSupported(),
			IDTokenScopeClaims:             cfg.idTokenScopeClaims,
			CustomScopeClaims:              customScopeClaims(cfg.scopes),
			AllowedClientAuthMethods:       cfg.allowedClientAuthMethods(),
			SecretVerifier:                 cfg.clientSecretVerifier(),
			RequireSenderConstrainedTokens: cfg.requireSenderConstrainedTokens(),
			AccessTokens:                   cfg.substores().AccessTokens(),
			OpaqueAccessTokens:             cfg.substores().OpaqueAccessTokens(),
			AccessTokenFormatFor:           cfg.formatForAudience,
			GrantRevocations:               cfg.substores().GrantRevocations(),
			RevocationStrategy:             cfg.atRevocation,
			Audit:                          auditEmitter,
			CustomGrants:                   customGrants,
			EnabledGrants:                  enabledGrantWireNames(cfg),
			DeviceCodes:                    cfg.substores().DeviceCodes(),
			CIBARequests:                   cfg.substores().CIBARequests(),
			CIBAMaxPollViolations:          cfg.cibaMaxPollViolations,
			ClientEncJWKs:                  encResolver,
			JWTBearer:                      jwtBearer.Verifier,
			ResolveAssertionSubject:        jwtBearer.ResolveSubject,
			JWTBearerAllowedClients:        jwtBearer.AllowedClients,
		}), http.MethodPost),
	)
	mountDeviceAuthorizationEndpoint(mux, cfg, auditEmitter, scopes, dpopVerifier, mtlsVerifier, assertionVerifiers.Device, certificateVerifier, strictCORS)
	mountBackchannelAuthenticationEndpoint(mux, cfg, auditEmitter, scopes, keySet, dpopVerifier, mtlsVerifier, assertionVerifiers.Backchannel, certificateVerifier, jarVerifiers.CIBA, strictCORS)
	// The interaction mount is deliberately not handed strictCORS: its
	// routes run on the narrower ceremony allowlist.
	onOpaqueOrigin := newOpaqueOriginWarner(cfg.logger)
	sessMgr, err := mountAuthorizeHandlers(
		mux, cfg, auditEmitter, scopes, keySet, encResolver, jarVerifiers.Authorize, locales, proxyTrust,
		interactionOrigins, ceremonyCORS, onOpaqueOrigin,
	)
	if err != nil {
		return nil, err
	}
	mountPAREndpoint(mux, cfg, auditEmitter, scopes, keySet, jarVerifiers.Authorize, assertionVerifiers.PAR, certificateVerifier, dpopVerifier, strictCORS)
	mountIntrospectionEndpoint(mux, cfg, auditEmitter, scopes, keySet, encResolver, assertionVerifiers.Introspect, certificateVerifier, claimUsers, subjectProjector, strictCORS)
	mountRevocationEndpoint(mux, cfg, auditEmitter, keySet, assertionVerifiers.Revoke, certificateVerifier, strictCORS)
	mountGrantManagementEndpoint(mux, cfg, auditEmitter, assertionVerifiers.Revoke, certificateVerifier, strictCORS)
	if err := mountSharedSignals(mux, cfg, keySet, dpopVerifier, mtlsVerifier, subjectProjector, publicCORS, strictCORS); err != nil {
		return nil, err
	}
	// The back-channel coordinator is normally reached through /end_session,
	// which mountEndSessionEndpoint skips when the session manager is nil.
	// DCR deletion has a second, independent path: it sends a direct Logout
	// Token to the deleted client from a pre-delete subject snapshot. Build the
	// same coordinator for that path when the store exposes both bounded grant
	// indexes. A machine-to-machine deployment without those optional indexes
	// still keeps its documented DCR deletion hook and does not acquire a new
	// startup requirement.
	var bcc *backchannel.Coordinator
	grants := cfg.substores().Grants()
	_, hasGrantClients := grants.(store.GrantClientLister)
	_, hasGrantSubjects := grants.(store.GrantSubjectLister)
	needsDCRDeletionBCL := cfg.dcr != nil && !nilcheck.IsNil(grants) && hasGrantClients && hasGrantSubjects
	if sessMgr != nil || needsDCRDeletionBCL {
		bcc, err = buildBackchannelCoordinator(cfg, keySet)
		if err != nil {
			return nil, err
		}
	}
	mountRegistrationEndpoint(mux, cfg, auditEmitter, scopes, strictCORS, bcc)
	mountEndSessionEndpoint(mux, cfg, auditEmitter, keySet, sessMgr, bcc, subjectProjector, locales, interactionOrigins, ceremonyCORS, onOpaqueOrigin)
	return mux, nil
}

// mountDiscovery registers the discovery document at every request path the
// configured issuer is discovered at. An issuer that carries a path is
// reachable two ways: RFC 8414 §3 inserts the well-known suffix ahead of the
// issuer path, while OpenID Connect Discovery 1.0 §4 appends it to the issuer,
// which is the form standard relying-party libraries derive. Both mounts serve
// the one handler built from the one document, so the second form costs a
// route entry and nothing else. A bare-host issuer derives a single path from
// both rules and is therefore mounted once.
//
// The concatenated path lands inside the issuer path, alongside the protocol
// endpoints, so an endpoint override can occupy it. That combination is
// rejected at construction time instead of shadowing the discovery document or
// panicking the router.
func mountDiscovery(mux *routeMux, cfg *config, publicCORS *cors.Public, discHandler http.Handler) error {
	handler := publicCORS.Handler(discHandler)
	mux.Handle(discoveryEndpointPath(cfg), handler)
	concatenated := discoveryConcatenatedPath(cfg)
	if concatenated == "" {
		return nil
	}
	if name, conflict := conflictingRouteName(cfg, concatenated); conflict {
		return newConfigurationError(name+" occupies "+concatenated+
			", the discovery URL relying parties derive from the issuer", nil)
	}
	mux.Handle(concatenated, handler)
	return nil
}

// mountProtectedResourceMetadata registers one read-only RFC 9728
// /.well-known/oauth-protected-resource handler per resource server
// configured through [WithProtectedResources]. Without the option no
// route is added. The well-known documents live at the OP root (not
// behind [WithMountPrefix]) because RFC 9728 §3 fixes their location, so
// the path is used verbatim rather than via [joinPath]. The OP issuer is
// stamped into authorization_servers for every document.
func mountProtectedResourceMetadata(mux *routeMux, cfg *config, publicCORS *cors.Public) error {
	for i := range cfg.protectedResources {
		pr := cfg.protectedResources[i]
		doc := protectedresource.Build(protectedresource.Input{
			Resource:                          pr.Resource,
			Issuer:                            cfg.issuer,
			ScopesSupported:                   pr.ScopesSupported,
			BearerMethodsSupported:            pr.BearerMethodsSupported,
			ResourceSigningAlgValuesSupported: pr.ResourceSigningAlgValuesSupported,
			JWKSURI:                           pr.JWKSURI,
			ResourceDocumentation:             pr.ResourceDocumentation,
		})
		handler, err := protectedresource.Handler(doc)
		if err != nil {
			return newConfigurationError("protected-resource metadata failed to marshal for "+pr.Resource, err)
		}
		mount, err := protectedresource.MetadataPath(pr.Resource)
		if err != nil {
			return newConfigurationError("protected-resource metadata path for "+pr.Resource, err)
		}
		mux.Handle(mount, publicCORS.Handler(handler))
	}
	return nil
}

// mountGrantManagementEndpoint registers the OAuth 2.0 Grant Management
// draft endpoint (GET / DELETE {endpoint}/{grant_id}) when the feature is
// enabled via [WithGrantManagement]. Without the option no route is added;
// discovery gates the advertisement on the same condition.
func mountGrantManagementEndpoint(
	mux *routeMux,
	cfg *config,
	auditEmitter audit.Emitter,
	assertionVerifier clientauth.AssertionVerifier,
	certificateVerifier clientauth.CertificateVerifier,
	strictCORS *cors.Strict,
) {
	if !cfg.grantManagementEnabled {
		return
	}
	queryEnabled := cfg.grantManagementActionEnabled(GrantActionQuery)
	revokeEnabled := cfg.grantManagementActionEnabled(GrantActionRevoke)
	var methods []string
	if queryEnabled {
		methods = append(methods, http.MethodGet)
	}
	if revokeEnabled {
		methods = append(methods, http.MethodDelete)
	}
	handler := strictCORS.HandlerWithMethods(grantmgmtendpoint.Handler(grantmgmtendpoint.Deps{
		Clients:                  cfg.clientStore(),
		Grants:                   cfg.substores().Grants(),
		RefreshTokens:            cfg.substores().RefreshTokens(),
		OpaqueAccessTokens:       cfg.substores().OpaqueAccessTokens(),
		AccessTokens:             cfg.substores().AccessTokens(),
		GrantRevocations:         cfg.substores().GrantRevocations(),
		RevocationStrategy:       cfg.atRevocation,
		AccessTokenTTL:           cfg.accessTokenTTL,
		Audit:                    auditEmitter,
		AssertionVerifier:        assertionVerifier,
		CertificateVerifier:      certificateVerifier,
		AllowedClientAuthMethods: cfg.allowedClientAuthMethods(),
		SecretVerifier:           cfg.clientSecretVerifier(),
		QueryEnabled:             queryEnabled,
		RevokeEnabled:            revokeEnabled,
		Clock:                    cfg.clock,
	}), methods...)
	base := protocolEndpointPath(cfg, cfg.endpoints.GrantManagement)
	mux.Handle(base+"/{grant_id}", handler)
}

// mountRegistrationEndpoint registers the /register and
// /register/{client_id} handlers when [WithDynamicRegistration] is
// configured. The two paths share a single [registrationendpoint.Handler]
// instance which discriminates on the URL shape internally; mounting
// them separately here is required because [http.ServeMux] does not
// admit a single pattern that matches both the bare and parameterised
// paths.
//
// Without the option the routes are absent — discovery already gates
// the advertisement on the same condition, so the OP cannot tell
// clients the endpoint exists while quietly serving 404.
func mountRegistrationEndpoint(
	mux *routeMux,
	cfg *config,
	auditEmitter audit.Emitter,
	scopes *scoperegistry.Registry,
	strictCORS *cors.Strict,
	bcc *backchannel.Coordinator,
) {
	if cfg.dcr == nil {
		return
	}
	// validateRegistration ran inside [config.validate] against the same
	// resolver, so the lookup here cannot fail in practice. The defensive
	// ok-check preserves the property that a misconfigured store does not
	// panic at request time.
	registry, ok := resolveClientRegistry(cfg.store)
	if !ok {
		return
	}
	grantSubjects, _ := cfg.substores().Grants().(store.GrantSubjectLister)
	// The path both mux entries below are keyed on. It is threaded into the
	// handler so its management-vs-registration discrimination reads the
	// same base the router mounted under, issuer path included.
	registerPath := protocolEndpointPath(cfg, cfg.endpoints.Register)
	deps := registrationendpoint.Deps{
		HighEntropyClientSecrets:             cfg.highEntropyClientSecrets,
		Issuer:                               cfg.issuer,
		MountPrefix:                          cfg.mountPrefix,
		RegisterPath:                         cfg.endpoints.Register,
		RegisterMountPath:                    registerPath,
		Clock:                                cfg.clock,
		Clients:                              registry,
		InitialAccessTokens:                  cfg.substores().InitialAccessTokens(),
		RegistrationAccessTokens:             cfg.substores().RegistrationAccessTokens(),
		Scopes:                               scopes,
		Open:                                 cfg.dcr.Open,
		OpenRegistrationDefaultScopes:        append([]string(nil), cfg.dcr.OpenRegistrationDefaultScopes...),
		AllowedGrantTypes:                    cfg.registrableGrantTypes(),
		Discovery:                            cfg.servedMetadata(),
		AllowedResponseTypes:                 append([]string(nil), cfg.dcr.AllowedResponseTypes...),
		PairwiseEnabled:                      cfg.pairwiseEnabled(),
		AllowLocalhostLoopback:               cfg.allowLocalhostRedirectURIs,
		HTTPSRedirectRequired:                cfg.requireHTTPSRedirectMetadata(),
		AllowInsecureBackchannelLogoutForDev: cfg.allowInsecureBackchannelLogoutForDev,
		JWEPolicy:                            cfg.jwePolicy(),
		SigningAlg:                           string(cfg.issuingAlg()),
		AllowedClientAuthMethods:             cfg.allowedClientAuthMethods(),
		MTLSClientAuth:                       cfg.mtlsClientAuthEnabled(),
		AllowedClientSigningAlgs:             cfg.clientSigningJOSEAlgs(),
		RequireSignedRequestObject:           cfg.requireSignedRequestObject(),
		RequestObjectEncryptionAlgs:          cfg.inboundEncryptionAlgs(),
		SectorResolver:                       buildSectorResolver(cfg),
		ValidateMetadata:                     wrapValidateMetadata(cfg.dcr.ValidateMetadata),
		Logger:                               cfg.logger,
		Audit:                                auditEmitter,
		OnClientDeleted:                      cfg.dcr.OnClientDeleted,
		OnClientDeletedSnapshot:              cfg.dcr.OnClientDeletedSnapshot,
		Backchannel:                          bcc,
		GrantSubjects:                        grantSubjects,
		RefreshTokens:                        cfg.substores().RefreshTokens(),
		Grants:                               cfg.substores().Grants(),
		AccessTokens:                         cfg.substores().AccessTokens(),
		OpaqueAccessTokens:                   cfg.substores().OpaqueAccessTokens(),
	}
	if cfg.sharedSignals {
		deps.SSFStreams = ssfSubstores(cfg.store).streams
	}
	handler := registrationendpoint.Handler(deps)
	mux.Handle(registerPath, strictCORS.HandlerWithMethods(handler, http.MethodPost))
	mux.Handle(registerPath+"/{client_id}", strictCORS.HandlerWithMethods(handler,
		http.MethodGet, http.MethodPut, http.MethodDelete))
}

// mountPAREndpoint registers the /par handler when the [feature.PAR] flag
// is enabled. Without the flag the route is absent — discovery already
// gates the advertisement on the same flag, so the OP cannot tell clients
// the endpoint exists while quietly serving 404.
//
// The JAR verifier is built once at the router scope (see
// [buildJARVerifiers]) and /par shares the /authorize instance; the
// /bc-authorize verifier shares its JTI store and resolver cache.
// A nil verifier signals that [feature.JAR] is off; the PAR handler
// surfaces invalid_request_object for any inbound request that
// carries a "request" parameter.
func mountPAREndpoint(
	mux *routeMux,
	cfg *config,
	auditEmitter audit.Emitter,
	scopes *scoperegistry.Registry,
	keySet *keys.Set,
	jarVerifier *jar.Verifier,
	assertionVerifier clientauth.AssertionVerifier,
	certificateVerifier clientauth.CertificateVerifier,
	dpopVerifier *dpop.Verifier,
	strictCORS *cors.Strict,
) {
	if !featureEnabled(cfg.features, feature.PAR) {
		return
	}
	mux.Handle(
		protocolEndpointPath(cfg, cfg.endpoints.PAR),
		strictCORS.HandlerWithMethods(parendpoint.Handler(parendpoint.Deps{
			Issuer:                     cfg.issuer,
			Clients:                    cfg.clientStore(),
			PARs:                       cfg.substores().PushedAuthRequests(),
			Scopes:                     scopes,
			RequestPolicy:              authorizeRequestPolicy(cfg),
			ExtensionPolicy:            authorizeExtensionPolicy(cfg, keySet),
			Clock:                      cfg.clock,
			TTL:                        cfg.parLifetime, // zero defers to parendpoint.DefaultTTL (60s).
			JAR:                        jarVerifier,
			DPoP:                       dpopVerifier,
			DPoPNonces:                 cfg.dpopNonces, // nil leaves the use_dpop_nonce challenge disabled.
			DPoPHTU:                    endpointURLs(cfg, cfg.endpoints.PAR, "pushed_authorization_request_endpoint"),
			AssertionVerifier:          assertionVerifier,
			CertificateVerifier:        certificateVerifier,
			AllowedClientAuthMethods:   cfg.allowedClientAuthMethods(),
			SecretVerifier:             cfg.clientSecretVerifier(),
			RequireSignedRequestObject: cfg.requireSignedRequestObject(),
			ClaimsParameterEnabled:     cfg.claimsParameterSupported(),
			ACRValuesSupported:         cfg.acrValuesSupportedCopy(),
			Audit:                      auditEmitter,
		}), http.MethodPost),
	)
}

// mountIntrospectionEndpoint registers the /introspect handler when the
// [feature.Introspect] flag is enabled.
func mountIntrospectionEndpoint(
	mux *routeMux,
	cfg *config,
	auditEmitter audit.Emitter,
	scopes *scoperegistry.Registry,
	keySet *keys.Set,
	encResolver *clientencjwks.Resolver,
	assertionVerifier clientauth.AssertionVerifier,
	certificateVerifier clientauth.CertificateVerifier,
	users store.UserStore,
	subjectProjector func(ctx context.Context, raw string, client *store.Client) (string, error),
	strictCORS *cors.Strict,
) {
	if !featureEnabled(cfg.features, feature.Introspect) {
		return
	}
	mux.Handle(
		protocolEndpointPath(cfg, cfg.endpoints.Introspect),
		strictCORS.HandlerWithMethods(introspectendpoint.Handler(introspectendpoint.Deps{
			Issuer:                     cfg.issuer,
			Clients:                    cfg.clientStore(),
			IntrospectionDelegates:     cfg.introspectionDelegates(),
			RefreshTokens:              cfg.substores().RefreshTokens(),
			Grants:                     cfg.substores().Grants(),
			UserStore:                  users,
			StrictOfflineAccess:        cfg.strictOfflineAccess,
			Keys:                       keySet,
			Scopes:                     scopes,
			Clock:                      cfg.clock,
			SigningKey:                 tokens.FromInternalEntry(keySet.Active()),
			AssertionVerifier:          assertionVerifier,
			CertificateVerifier:        certificateVerifier,
			AllowedClientAuthMethods:   cfg.allowedClientAuthMethods(),
			SecretVerifier:             cfg.clientSecretVerifier(),
			RequireSignedIntrospection: cfg.requireSignedIntrospection(),
			AccessTokens:               cfg.substores().AccessTokens(),
			OpaqueAccessTokens:         cfg.substores().OpaqueAccessTokens(),
			GrantRevocations:           cfg.substores().GrantRevocations(),
			RevocationStrategy:         cfg.atRevocation,
			Audit:                      auditEmitter,
			ClientEncJWKs:              encResolver,
			SubjectProjector:           subjectProjector,
		}), http.MethodPost),
	)
}

// mountRevocationEndpoint registers the /revoke handler when the
// [feature.Revoke] flag is enabled.
func mountRevocationEndpoint(
	mux *routeMux,
	cfg *config,
	auditEmitter audit.Emitter,
	keySet *keys.Set,
	assertionVerifier clientauth.AssertionVerifier,
	certificateVerifier clientauth.CertificateVerifier,
	strictCORS *cors.Strict,
) {
	if !featureEnabled(cfg.features, feature.Revoke) {
		return
	}
	mux.Handle(
		protocolEndpointPath(cfg, cfg.endpoints.Revoke),
		strictCORS.HandlerWithMethods(revokeendpoint.Handler(revokeendpoint.Deps{
			Issuer:                   cfg.issuer,
			Clients:                  cfg.clientStore(),
			RefreshTokens:            cfg.substores().RefreshTokens(),
			Keys:                     keySet,
			Clock:                    cfg.clock,
			AssertionVerifier:        assertionVerifier,
			CertificateVerifier:      certificateVerifier,
			AllowedClientAuthMethods: cfg.allowedClientAuthMethods(),
			SecretVerifier:           cfg.clientSecretVerifier(),
			AccessTokens:             cfg.substores().AccessTokens(),
			OpaqueAccessTokens:       cfg.substores().OpaqueAccessTokens(),
			GrantRevocations:         cfg.substores().GrantRevocations(),
			RevocationStrategy:       cfg.atRevocation,
			AccessTokenTTL:           cfg.accessTokenTTL,
			Audit:                    auditEmitter,
		}), http.MethodPost),
	)
}

// mountAuthorizeHandlers wires the /authorize, /interaction and StepRedirect
// callback routes.
// Returns a [*sessions.Manager] reused by [mountEndSessionEndpoint], or
// nil when the configured grants do not require the authorize endpoint.
//
// The function does not receive the router-wide strict CORS layer. Every
// cross-origin surface it mounts belongs to the interaction ceremony and
// therefore runs on ceremonyCORS, built from the same narrow allowlist
// the /interaction CSRF gate enforces. Keeping the wide allowlist out of
// scope is what makes the narrow list the default for this mount: a
// route added here later cannot pick up the wide list by accident,
// because no name in this function is bound to it.
//
// The JAR verifier is built once at the router scope (see
// [buildJARVerifiers]) and /par shares the same instance. A nil
// verifier signals that [feature.JAR] is off;
// the authorize handler treats it as "request_uri / request not
// supported" rather than panicking.
func mountAuthorizeHandlers(
	mux *routeMux,
	cfg *config,
	auditEmitter audit.Emitter,
	scopes *scoperegistry.Registry,
	keySet *keys.Set,
	encResolver *clientencjwks.Resolver,
	jarVerifier *jar.Verifier,
	locales *i18n.Resolver,
	proxyTrust *proxy.Trust,
	interactionOrigins *csrf.Allowlist,
	ceremonyCORS *cors.Strict,
	onOpaqueOrigin func(),
) (*sessions.Manager, error) {
	if !grantsRequireAuthorizeEndpoint(cfg.grants) {
		return nil, nil //nolint:nilnil // documented "no manager needed" sentinel.
	}
	jarmSigner, err := buildJARMSigner(cfg, keySet)
	if err != nil {
		return nil, err
	}
	cookieCodec, sessMgr, err := buildSessionMachinery(cfg)
	if err != nil {
		return nil, err
	}
	csrfCurrent, csrfPrevious := deriveCSRFSigningKeys(cfg.cookieKeys)
	csrfSigner, err := csrf.NewSigner(csrfCurrent, csrfPrevious...)
	if err != nil {
		return nil, newConfigurationError("csrf signer construction failed", err)
	}
	orchestrator, err := buildOrchestrator(cfg, sessMgr)
	if err != nil {
		return nil, err
	}
	authorizePath := protocolEndpointPath(cfg, cfg.endpoints.Authorize)
	interactionPath := protocolEndpointPath(cfg, cfg.endpoints.Interaction)
	spaLoginMount, spaStaticDir, spaCSP := spaWiringFor(cfg)
	var callbackPath string
	if hasRedirectStep(cfg.loginFlow) {
		callbackPath = protocolEndpointPath(cfg, cfg.endpoints.Callback)
	}
	handler := authorizeendpoint.Handler(authorizeendpoint.Deps{
		Clients:                  cfg.clientStore(),
		Logger:                   cfg.logger,
		Codes:                    cfg.substores().AuthorizationCodes(),
		Grants:                   cfg.substores().Grants(),
		Transactions:             transactionalStore(cfg.store),
		RequestPolicy:            authorizeRequestPolicy(cfg),
		ExtensionPolicy:          authorizeExtensionPolicy(cfg, keySet),
		Interactions:             cfg.substores().Interactions(),
		PARs:                     authorizePARStore(cfg),
		JARM:                     jarmSigner,
		JAR:                      jarVerifier,
		Sessions:                 sessMgr,
		CookieCodec:              cookieCodec,
		CSRF:                     csrfSigner,
		InteractionOrigins:       interactionOrigins,
		OnOpaqueOrigin:           onOpaqueOrigin,
		Driver:                   cfg.interactionD,
		Authn:                    orchestrator,
		Scopes:                   scopes,
		AuthorizePath:            authorizePath,
		InteractionPath:          interactionPath,
		InteractionLocation:      publishedEndpointPath(cfg, cfg.endpoints.Interaction),
		CallbackPath:             callbackPath,
		CallbackKinds:            redirectStepKinds(cfg.loginFlow),
		SPALoginMount:            spaLoginMount,
		SPAStaticDir:             spaStaticDir,
		SPAContentSecurityPolicy: spaCSP,
		Clock:                    cfg.clock,
		CompletionKey:            deriveCompletionKey(cfg.cookieKeys[0]),
		RequirePAR:               cfg.requirePAR(),
		Issuer:                   cfg.issuer,
		SubjectProjector:         subjectProjectorFor(cfg),
		UserByUsername:           cfg.usernameLookup(),
		AllowPrivateNetworkJAR:   cfg.allowPrivateNetworkJAR,
		ClaimsParameterEnabled:   cfg.claimsParameterSupported(),
		CustomScopeClaims:        customScopeClaims(cfg.scopes),
		ACRValuesSupported:       cfg.acrValuesSupportedCopy(),
		ACRResolver:              newACRResolver(cfg),
		ACRSatisfier:             newACRSatisfier(cfg, orchestrator),
		LocaleResolver:           locales,
		ProxyTrust:               proxyTrust,
		ClientEncJWKs:            encResolver,
		FirstPartyClients:        firstPartyClientSet(cfg),
		Audit:                    auditEmitter,
	})
	// /authorize and the SPA shell are top-level navigation targets, not
	// fetch surfaces, so they carry no CORS layer at all.
	mux.Handle(authorizePath, handler)
	if callbackPath != "" {
		// The upstream returns the browser here by top-level navigation,
		// like /authorize, so the callback carries no CORS layer either.
		mux.Handle(callbackPath+"/{kind}", handler)
	}
	interactionCORS := ceremonyCORS.HandlerWithMethods(handler, http.MethodGet, http.MethodPost, http.MethodDelete)
	if spaLoginMount == "" {
		mux.Handle(interactionPath+"/{uid}", interactionCORS)
	} else {
		mux.Handle(spaLoginMount+"/state/{uid}", interactionCORS)
		mux.Handle(spaLoginMount+"/{uid}", handler)
		if spaStaticDir != "" {
			// A login UI hosted off-issuer loads the bundle's module
			// scripts cross-origin, which needs the same allowlist the
			// rest of the ceremony runs on.
			mux.Handle(spaLoginMount+"/assets/{path...}", ceremonyCORS.HandlerWithMethods(handler, http.MethodGet, http.MethodHead))
		}
	}
	return sessMgr, nil
}

// mountEndSessionEndpoint registers the /end_session handler.
//
// The endpoint is a browser-facing ceremony, not an API surface: its
// confirmation step renders an HTML form carrying a double-submit CSRF
// token and posts back to the OP. It therefore runs on the same narrow
// ceremony allowlist the /interaction routes do, at both layers — as the
// allowlist the confirmation POST's CSRF gate enforces, and as the
// allowlist of the CORS layer wrapping the route. Handing it the
// router-wide list on either layer would admit a client's redirect_uri
// origin to a ceremony it does not participate in.
func mountEndSessionEndpoint(
	mux *routeMux,
	cfg *config,
	auditEmitter audit.Emitter,
	keySet *keys.Set,
	sessMgr *sessions.Manager,
	bcc *backchannel.Coordinator,
	subjectProjector func(ctx context.Context, raw string, client *store.Client) (string, error),
	locales *i18n.Resolver,
	ceremonyOrigins *csrf.Allowlist,
	ceremonyCORS *cors.Strict,
	onOpaqueOrigin func(),
) {
	if sessMgr == nil {
		return
	}
	mux.Handle(
		protocolEndpointPath(cfg, cfg.endpoints.EndSession),
		ceremonyCORS.HandlerWithMethods(endsession.Handler(endsession.Deps{
			Issuer:             cfg.issuer,
			Origins:            ceremonyOrigins,
			Clients:            cfg.clientStore(),
			Sessions:           sessMgr,
			Keys:               keySet,
			Clock:              cfg.clock,
			LocaleResolver:     locales,
			Backchannel:        bcc,
			Grants:             cfg.substores().Grants(),
			AccessTokens:       cfg.substores().AccessTokens(),
			RefreshTokens:      cfg.substores().RefreshTokens(),
			OpaqueAccessTokens: cfg.substores().OpaqueAccessTokens(),
			AccessTokenTTL:     cfg.accessTokenTTL,
			GrantRevocations:   cfg.substores().GrantRevocations(),
			RevocationStrategy: cfg.atRevocation,
			SubjectProjector:   subjectProjector,
			Audit:              auditEmitter,
			ConfirmTemplate:    cfg.logoutUI.ConfirmTemplate,
			SignedOutTemplate:  cfg.logoutUI.SignedOutTemplate,
			LogoutCSP:          cfg.logoutUI.ContentSecurityPolicy,
			OnOpaqueOrigin:     onOpaqueOrigin,
		}), http.MethodGet, http.MethodHead, http.MethodPost),
	)
}

// mountDeviceAuthorizationEndpoint registers the
// /device_authorization handler when the device_code grant is
// configured (via [WithDeviceCodeGrant] or by including
// [grant.DeviceCode] in [WithGrants]). The mount is gated on the
// resolved grant configuration so a deployment that does not enable
// the grant keeps the route absent — the discovery document advertises
// the endpoint with the same gating, so the OP cannot tell clients the
// endpoint exists while quietly serving 404.
//
// The substore is reached through [store.Store.DeviceCodes];
// [validateDeviceCodeGrant] runs ahead of the router so a
// configured grant without a wired substore is rejected at
// construction time. The handler retains a defensive nil guard so
// any residual misconfiguration surfaces as 500 server_error
// rather than a nil-interface panic.
func mountDeviceAuthorizationEndpoint(
	mux *routeMux,
	cfg *config,
	auditEmitter audit.Emitter,
	scopes *scoperegistry.Registry,
	dpopVerifier *dpop.Verifier,
	mtlsVerifier *mtls.Verifier,
	assertionVerifier clientauth.AssertionVerifier,
	certificateVerifier clientauth.CertificateVerifier,
	strictCORS *cors.Strict,
) {
	if !cfg.grantEnabled(grant.DeviceCode) {
		return
	}
	mux.Handle(
		protocolEndpointPath(cfg, cfg.endpoints.DeviceAuthorization),
		strictCORS.HandlerWithMethods(devicecodeendpoint.Handler(devicecodeendpoint.Deps{
			AuthorizationDetailsEnabled: len(cfg.authorizationDetailTypes) > 0,
			Issuer:                      cfg.issuer,
			VerificationURI:             cfg.deviceVerificationURI,
			Clients:                     cfg.clientStore(),
			DeviceCodes:                 cfg.substores().DeviceCodes(),
			Scopes:                      scopes,
			Clock:                       cfg.clock,
			AssertionVerifier:           assertionVerifier,
			CertificateVerifier:         certificateVerifier,
			AllowedClientAuthMethods:    cfg.allowedClientAuthMethods(),
			SecretVerifier:              cfg.clientSecretVerifier(),
			DPoP:                        dpopVerifier,
			DPoPNonces:                  cfg.dpopNonces,
			DPoPHTU:                     endpointURLs(cfg, cfg.endpoints.DeviceAuthorization, "device_authorization_endpoint"),
			MTLS:                        mtlsVerifier,
			RequireSenderConstraint:     cfg.requireSenderConstrainedTokens(),
			DeviceCodeTTL:               cfg.effectiveDeviceCodeExpiry(),
			PollInterval:                cfg.effectiveDeviceCodePollInterval(),
			Audit:                       auditEmitter,
		}), http.MethodPost),
	)
}

// cibaHintResolverAdapter bridges the public [HintResolver] surface
// onto the internal [cibaendpoint.HintResolver] interface. The two
// have identical method signatures (HintKind is a type alias) but
// the wrapper preserves the public/internal split so a future
// internal-only refactor cannot leak through the public option.
type cibaHintResolverAdapter struct {
	r HintResolver
}

// Resolve forwards to the wrapped public resolver.
func (a cibaHintResolverAdapter) Resolve(ctx context.Context, kind ciba.HintKind, value string) (string, error) {
	return a.r.Resolve(ctx, kind, value)
}

// mountBackchannelAuthenticationEndpoint registers the /bc-authorize
// handler when the CIBA grant is configured (via [WithCIBAGrant] or by
// including [grant.CIBA] in [WithGrants]). The mount is gated on
// the resolved grant configuration so a deployment that does not
// enable the grant keeps the route absent — the discovery document
// advertises the endpoint with the same gating, so the OP cannot
// tell clients the endpoint exists while quietly serving 404.
//
// The substore is reached through [store.Store.CIBARequests];
// [validateCIBAGrant] runs ahead of the router so a configured
// grant without a wired substore (or HintResolver) is rejected at
// construction time. The handler retains a defensive nil guard so
// any residual misconfiguration surfaces as 500 server_error rather
// than a nil-interface panic.
//
// The JAR verifier is the /bc-authorize use built by
// [buildJARVerifiers]: it shares the JTI store and resolver cache with
// the /authorize one but carries the FAPI-CIBA jti/iat MUSTs. A nil
// verifier signals that [feature.JAR] is off; the cibaendpoint
// handler surfaces invalid_request_object for any inbound request
// that carries a "request" parameter, and rejects requests under
// FAPI-CIBA (which mandates the parameter) with invalid_request.
//
// The OP keyset is threaded in so the handler can verify an inbound
// id_token_hint against the keys that signed it (CIBA Core 1.0 §7.1);
// it is the same [keys.Set] /end_session verifies its own hint
// against, so both surfaces honour the retiring-key window
// identically.
func mountBackchannelAuthenticationEndpoint(
	mux *routeMux,
	cfg *config,
	auditEmitter audit.Emitter,
	scopes *scoperegistry.Registry,
	keySet *keys.Set,
	dpopVerifier *dpop.Verifier,
	mtlsVerifier *mtls.Verifier,
	assertionVerifier clientauth.AssertionVerifier,
	certificateVerifier clientauth.CertificateVerifier,
	jarVerifier *jar.Verifier,
	strictCORS *cors.Strict,
) {
	if !cfg.grantEnabled(grant.CIBA) {
		return
	}
	var resolver cibaendpoint.HintResolver
	if cfg.cibaHintResolver != nil {
		resolver = cibaHintResolverAdapter{r: cfg.cibaHintResolver}
	}
	mux.Handle(
		protocolEndpointPath(cfg, cfg.endpoints.Backchannel),
		strictCORS.HandlerWithMethods(cibaendpoint.Handler(cibaendpoint.Deps{
			AuthorizationDetailsEnabled: len(cfg.authorizationDetailTypes) > 0,
			Issuer:                      cfg.issuer,
			Clients:                     cfg.clientStore(),
			CIBARequests:                cfg.substores().CIBARequests(),
			Scopes:                      scopes,
			Keys:                        keySet,
			Clock:                       cfg.clock,
			AssertionVerifier:           assertionVerifier,
			CertificateVerifier:         certificateVerifier,
			AllowedClientAuthMethods:    cfg.allowedClientAuthMethods(),
			SecretVerifier:              cfg.clientSecretVerifier(),
			DPoP:                        dpopVerifier,
			DPoPNonces:                  cfg.dpopNonces,
			DPoPHTU:                     endpointURLs(cfg, cfg.endpoints.Backchannel, "backchannel_authentication_endpoint"),
			MTLS:                        mtlsVerifier,
			RequireSenderConstraint:     cfg.requireSenderConstrainedTokens(),
			JAR:                         jarVerifier,
			RequireSignedAuthRequest:    cfg.requireSignedBackchannelRequest(),
			FAPICIBAProfileActive:       cfg.fapiCIBAProfileActive(),
			ACRValuesSupported:          cfg.acrValuesSupportedCopy(),
			HintResolver:                resolver,
			SubjectProjector:            subjectProjectorFor(cfg),
			DefaultExpiresIn:            cfg.effectiveCIBADefaultExpiresIn(),
			MaxExpiresIn:                cfg.cibaMaxExpiresIn,
			PollInterval:                cfg.effectiveCIBAPollInterval(),
			Audit:                       auditEmitter,
		}), http.MethodPost),
	)
}

// buildSectorResolver constructs the [sector.Resolver] the DCR
// validator drives at registration time. The resolver inherits the
// embedder clock so a frozen-clock test fixture sees deterministic
// cache TTL bookkeeping, and honours the
// [WithAllowPrivateNetwork] ([OutboundSector]) opt-in for embedders that host
// their RPs on a private network. Construction is unconditional —
// even DCR registrations that omit sector_identifier_uri pay only
// the resolver allocation, and the validator short-circuits on the
// empty value.
//
// extra is applied last. The metadata-document validator passes the
// document budget, so the fetch it nests stays inside the slots left to
// unregistered callers.
func buildSectorResolver(cfg *config, extra ...sector.Option) *sector.Resolver {
	opts := []sector.Option{sector.WithClock(cfg.clock), sector.WithLogger(cfg.logger), sector.WithOptIn(optInSector)}
	if cfg.allowPrivateNetworkSector {
		opts = append(opts, sector.AllowPrivateNetwork())
	}
	return sector.New(append(opts, extra...)...)
}

// wrapValidateMetadata adapts a caller-supplied
// [DynamicRegistration.ValidateMetadata] hook (which sees the public
// op.ClientMetadata) into the internal-package signature
// (registrationendpoint.ClientMetadata). internal/* must not import
// op/, so the conversion lives here.
//
// A nil input returns nil so the internal handler can short-circuit
// the hook entirely.
func wrapValidateMetadata(fn func(ctx context.Context, m ClientMetadata) error) func(ctx context.Context, m registrationendpoint.ClientMetadata) error {
	if fn == nil {
		return nil
	}
	return func(ctx context.Context, m registrationendpoint.ClientMetadata) error {
		return fn(ctx, fromInternalMetadata(m))
	}
}

// fromInternalMetadata projects the internal-shape metadata onto the
// public [ClientMetadata]. The two structs are field-for-field
// identical; the conversion exists solely to honour the rule that
// internal/* must not import op/.
func fromInternalMetadata(m registrationendpoint.ClientMetadata) ClientMetadata {
	return ClientMetadata{
		RedirectURIs:                      m.RedirectURIs,
		GrantTypes:                        m.GrantTypes,
		ResponseTypes:                     m.ResponseTypes,
		Scope:                             m.Scope,
		TokenEndpointAuthMethod:           m.TokenEndpointAuthMethod,
		TokenEndpointAuthSigningAlg:       m.TokenEndpointAuthSigningAlg,
		TLSClientAuthSubjectDN:            m.TLSClientAuthSubjectDN,
		TLSClientAuthSANDNS:               m.TLSClientAuthSANDNS,
		TLSClientAuthSANURI:               m.TLSClientAuthSANURI,
		TLSClientAuthSANIP:                m.TLSClientAuthSANIP,
		TLSClientAuthSANEmail:             m.TLSClientAuthSANEmail,
		ApplicationType:                   m.ApplicationType,
		SubjectType:                       m.SubjectType,
		IDTokenSignedResponseAlg:          m.IDTokenSignedResponseAlg,
		SectorIdentifierURI:               m.SectorIdentifierURI,
		ClientName:                        m.ClientName,
		ClientURI:                         m.ClientURI,
		LogoURI:                           m.LogoURI,
		PolicyURI:                         m.PolicyURI,
		TosURI:                            m.TosURI,
		JWKsURI:                           m.JWKsURI,
		JWKs:                              m.JWKs,
		Contacts:                          m.Contacts,
		DefaultMaxAge:                     clone.Int64Ptr(m.DefaultMaxAge),
		RequireAuthTime:                   m.RequireAuthTime,
		DefaultACRValues:                  m.DefaultACRValues,
		InitiateLoginURI:                  m.InitiateLoginURI,
		RequestURIs:                       m.RequestURIs,
		RequestObjectSigningAlg:           m.RequestObjectSigningAlg,
		RequestObjectEncryptionAlg:        m.RequestObjectEncryptionAlg,
		RequestObjectEncryptionEnc:        m.RequestObjectEncryptionEnc,
		IDTokenEncryptedResponseAlg:       m.IDTokenEncryptedResponseAlg,
		IDTokenEncryptedResponseEnc:       m.IDTokenEncryptedResponseEnc,
		UserInfoEncryptedResponseAlg:      m.UserInfoEncryptedResponseAlg,
		UserInfoEncryptedResponseEnc:      m.UserInfoEncryptedResponseEnc,
		AuthorizationEncryptedResponseAlg: m.AuthorizationEncryptedResponseAlg,
		AuthorizationEncryptedResponseEnc: m.AuthorizationEncryptedResponseEnc,
		IntrospectionSignedResponseAlg:    m.IntrospectionSignedResponseAlg,
		UserInfoSignedResponseAlg:         m.UserInfoSignedResponseAlg,
		IntrospectionEncryptedResponseAlg: m.IntrospectionEncryptedResponseAlg,
		IntrospectionEncryptedResponseEnc: m.IntrospectionEncryptedResponseEnc,
		PostLogoutRedirectURIs:            m.PostLogoutRedirectURIs,
		BackchannelLogoutURI:              m.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired:  m.BackchannelLogoutSessionRequired,
	}
}

// spaWiringFor projects the resolved [SPAUI] wiring onto the
// authorizeendpoint deps fields. Any other mode returns empty values;
// the consumer treats it as "legacy /interaction wiring".
func spaWiringFor(cfg *config) (loginMount, staticDir, csp string) {
	if cfg.ui.spa == nil {
		return "", "", ""
	}
	return cfg.ui.spa.loginMount, cfg.ui.spa.staticDir, cfg.ui.spa.csp
}

// customScopeClaims projects the public scope catalogue onto the
// runtime-only scope -> claim-name mapping consumed by /userinfo.
// Scopes with no claim mapping are omitted entirely so downstream code
// can treat absence and "no custom claims" identically.
func customScopeClaims(scopes []Scope) map[string][]string {
	out := make(map[string][]string)
	for _, s := range scopes {
		if len(s.Claims) == 0 {
			continue
		}
		out[s.Name] = append([]string(nil), s.Claims...)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// authorizePARStore returns the substore the authorize handler should use
// to consume PAR records when the feature is enabled. When PAR is
// disabled the helper returns nil, which the handler treats as
// "request_uri is not supported".
//
// The function exists so the wiring at [mountAuthorizeHandlers] reads as
// a flat field assignment rather than a multi-line conditional.
func authorizePARStore(cfg *config) store.PushedAuthRequestStore {
	if !featureEnabled(cfg.features, feature.PAR) {
		return nil
	}
	return cfg.substores().PushedAuthRequests()
}
