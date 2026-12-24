package op

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/internal/assertiongrant"
	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/chooser"
	"github.com/libraz/go-oidc-provider/internal/authn/consent"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/backchannel"
	"github.com/libraz/go-oidc-provider/internal/cimd"
	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/clientencjwks"
	"github.com/libraz/go-oidc-provider/internal/cookie"
	"github.com/libraz/go-oidc-provider/internal/csrf"
	"github.com/libraz/go-oidc-provider/internal/discovery"
	"github.com/libraz/go-oidc-provider/internal/dpop"
	"github.com/libraz/go-oidc-provider/internal/i18n"
	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/jar"
	"github.com/libraz/go-oidc-provider/internal/jarm"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/metrics"
	"github.com/libraz/go-oidc-provider/internal/mtls"
	"github.com/libraz/go-oidc-provider/internal/nilcheck"
	"github.com/libraz/go-oidc-provider/internal/proxy"
	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
	"github.com/libraz/go-oidc-provider/internal/sector"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/store"
)

// clientStore returns the client store every endpoint resolves client_id
// through: the client ID metadata document decorator when
// [WithClientIDMetadataDocuments] is set, the configured store otherwise.
// Reading [store.Store.Clients] directly would bypass the decorator.
func (c *config) clientStore() store.ClientStore {
	if c.clients != nil {
		return c.clients
	}
	return c.substores().Clients()
}

// buildClientStore installs the client ID metadata document decorator in
// [config.clients]. It runs once per Provider so every endpoint shares one
// document cache and one singleflight group.
func buildClientStore(cfg *config, scopes *scoperegistry.Registry) {
	if cfg.cimd == nil {
		return
	}
	opts := registrationendpoint.MetadataDocumentOptions{
		AllowedGrantTypes:           enabledGrantWireNames(cfg),
		AllowedResponseTypes:        cfg.staticClientAllowedResponseTypes(),
		AllowedClientAuthMethods:    cfg.allowedClientAuthMethods(),
		AllowedClientSigningAlgs:    cfg.clientSigningJOSEAlgs(),
		PairwiseEnabled:             cfg.pairwiseEnabled(),
		SigningAlg:                  string(cfg.issuingAlg()),
		JWEPolicy:                   cfg.jwePolicy(),
		RequireSignedRequestObject:  cfg.requireSignedRequestObject(),
		HTTPSRedirectRequired:       cfg.requireHTTPSRedirectMetadata(),
		RequestObjectEncryptionAlgs: cfg.inboundEncryptionAlgs(),
		Discovery:                   cfg.servedMetadata(),
		SectorResolver:              buildSectorResolver(cfg, sector.WithLoadGate(remotecache.UnregisteredLoadGate())),
		Logger:                      cfg.logger,
	}
	resources := make([]string, 0, len(cfg.protectedResources))
	for i := range cfg.protectedResources {
		resources = append(resources, cfg.protectedResources[i].Resource)
	}
	cfg.clients = cimd.New(cimd.Config{
		Inner: cfg.substores().Clients(),
		Validate: func(raw []byte, documentURL string) (*store.Client, error) {
			return registrationendpoint.ValidateClientMetadataDocument(raw, documentURL, opts)
		},
		Allow:        cfg.cimd.Allow,
		AllowPrivate: cfg.allowPrivateNetworkCIMD,
		OptIn:        optInClientIDMetadata,
		Audit:        cfg.effectiveAuditEmitter(),
		Logger:       cfg.logger,
		Clock:        cfg.clock,
		Resources:    resources,
		PublicScopes: scopes.PublicNames(),
	})
}

// buildMetricsCollector populates [config.metricsCollector] when
// [WithPrometheus] supplied a registry. The function builds the
// static-client allowlist up front so the bridge has a closed set to
// project client_id onto: a client absent from it collapses onto the
// empty label rather than putting a request-supplied identifier into
// the metric.
//
// The collector counts what the OP's own audit-event chain reports and
// nothing else; internal/metrics states the scope, and what falls
// outside it belongs to the embedder.
//
// The collector is registered on the embedder-supplied registry with
// the issuer stamped on every metric as a constant label, so two
// Providers can share one registry. A collision — which now means two
// Providers claiming the same issuer — is surfaced as a configuration
// error so the misconfiguration fails fast at start-up.
func buildMetricsCollector(cfg *config) error {
	if cfg.promRegistry == nil {
		return nil
	}
	staticIDs := make(map[string]struct{}, len(cfg.staticClients))
	for i := range cfg.staticClients {
		staticIDs[cfg.staticClients[i].ID] = struct{}{}
	}
	collector, err := metrics.New(cfg.promRegistry, metrics.Options{
		StaticClientIDs: staticIDs,
		Issuer:          cfg.issuer,
	})
	if err != nil {
		return newConfigurationError("WithPrometheus collector registration failed", err)
	}
	cfg.metricsCollector = collector
	return nil
}

// buildLocaleResolver assembles the [i18n.Resolver] from the seed
// bundles plus any embedder overrides registered through [WithLocaleBundle].
// Override entries are merged on top of the existing bundle for the
// same tag at key granularity: the embedder's keys win on collision,
// keys present only on the existing bundle are preserved. This means
// embedders override only the strings they care about without having
// to re-supply the entire seed catalogue. [WithLocaleBundle] refuses a key
// supplied twice, so the order of the merges never decides a value.
func buildLocaleResolver(cfg *config) (*i18n.Resolver, error) {
	seeds, err := i18n.DefaultBundles()
	if err != nil {
		return nil, newConfigurationError("embedded locale bundles failed to load", err)
	}
	bundles := make(map[i18n.Tag]*i18n.Bundle, len(seeds)+len(cfg.localeBundles))
	order := make([]i18n.Tag, 0, len(seeds)+len(cfg.localeBundles))
	for _, b := range seeds {
		bundles[b.Tag()] = b
		order = append(order, b.Tag())
	}
	for _, b := range cfg.localeBundles {
		if b.internal == nil {
			continue
		}
		tag := b.internal.Tag()
		if existing, exists := bundles[tag]; exists {
			merged, mergeErr := existing.Merge(b.internal)
			if mergeErr != nil {
				return nil, newConfigurationError("WithLocaleBundle: "+mergeErr.Error(), mergeErr)
			}
			bundles[tag] = merged
			continue
		}
		order = append(order, tag)
		bundles[tag] = b.internal
	}
	merged := make([]*i18n.Bundle, 0, len(order))
	for _, t := range order {
		merged = append(merged, bundles[t])
	}
	resolver, err := i18n.NewResolver(i18n.ParseTag(string(cfg.defaultLocale)), merged...)
	if err != nil {
		// Backstop: config.validateLocales already rejects a default
		// locale no bundle serves, and the merge above cannot produce a
		// duplicate or nil bundle. Typed anyway so no exit path out of
		// [New] escapes the IsServerError / IsClientError partition.
		return nil, newConfigurationError("locale resolver construction failed", err)
	}
	if cfg.preferredLocaleStore != nil {
		resolver.WithPreferredLocaleStore(preferredLocaleStoreAdapter{store: cfg.preferredLocaleStore})
	}
	if err := validateAdvertisedLocales(cfg, resolver); err != nil {
		return nil, err
	}
	return resolver, nil
}

// validateAdvertisedLocales rejects an explicit
// [DiscoveryMetadata.UILocalesSupported] entry that no registered
// bundle serves. `ui_locales_supported` is a contract, not a hint: an
// RP that echoes an advertised tag back as `ui_locales` has to land on
// a bundle, so the advertised set must be a subset of the selectable
// one. The derived path — the resolver's own registration list, see
// [buildDiscoveryInput] — holds that by construction; only the
// embedder's explicit override can break it, and it does so silently
// at request time unless the mismatch is caught here.
func validateAdvertisedLocales(cfg *config, locales *i18n.Resolver) error {
	for _, advertised := range cfg.discoveryMetadata.UILocalesSupported {
		if _, ok := locales.Match(i18n.ParseTag(advertised)); !ok {
			return newConfigurationError("WithDiscoveryMetadata advertises ui_locales_supported entry "+
				strconv.Quote(advertised)+", which no registered locale bundle serves", nil)
		}
	}
	return nil
}

// buildProxyTrust constructs the runtime [proxy.Trust] consumed by the
// authorize endpoint to resolve the client IP / scheme / host through
// X-Forwarded-* headers when the request arrives from a trusted CIDR.
//
// The X-Forwarded-Host allowlist is the union of:
//
//   - the canonical issuer host derived from [WithIssuer] (auto-
//     included so the typical single-hostname deployment requires no
//     further configuration);
//   - explicit entries from [WithTrustedProxyHosts] (multi-hostname
//     deployments).
//
// An empty allowlist makes [proxy.Trust] honour any XFH a trusted
// proxy sends. op.New requires a valid issuer, so the issuer host is
// always present and that case is unreachable through it; the startup
// WARN below names it should a caller ever get there.
//
// A nil return is the documented "no proxy trusted" signal — the
// authorize endpoint passes a nil trust to [proxy.Resolve] which falls
// back to [http.Request.RemoteAddr] without consulting forwarded
// headers.
func buildProxyTrust(cfg *config) (*proxy.Trust, error) {
	if len(cfg.trustedProxies) == 0 {
		return nil, nil //nolint:nilnil // documented "no proxy trusted" sentinel.
	}
	hosts := append([]string(nil), cfg.trustedProxyHosts...)
	if h := issuerHost(cfg.issuer); h != "" {
		hosts = append(hosts, h)
	}
	if len(hosts) == 0 && cfg.startupLog() != nil {
		cfg.startupLog().Warn(
			"proxy: WithTrustedProxies configured without a host allowlist; X-Forwarded-Host from any trusted proxy will be honoured",
		)
	}
	t, err := proxy.NewTrustWithHosts(cfg.trustedProxies, hosts)
	if err != nil {
		return nil, newConfigurationError("proxy trust construction failed", err)
	}
	return t, nil
}

// issuerHost returns the lowercase host of the canonical issuer URL
// or "" when issuer is empty / malformed. An IPv6 literal keeps its
// brackets, the RFC 7239 form the proxy trust extracts from an
// X-Forwarded-Host value, so the auto-allowlisted entry matches it.
func issuerHost(issuer string) string {
	if issuer == "" {
		return ""
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// buildInteractionOriginAllowlist composes the Origin / Referer allowlist
// the /interaction CSRF gate enforces on every state-changing request. It
// is the OP's own canonical origin plus the explicit [WithCORSOrigins]
// entries, and deliberately NOT the wider list [buildOriginAllowlist]
// hands to the CORS layer.
//
// The difference is the per-client redirect_uri origins. Admitting those
// is right for CORS — an SPA relying party calls /token and /userinfo from
// the page its redirect_uri landed on — but at /interaction it would mean
// an origin registered by one client can post to the consent ceremony of
// another, which is the whole ceremony's trust boundary. The interaction
// UI is served by the OP itself (the HTML driver, or the SPA shell mounted
// for [SPAUI]); an embedder that hosts it on a separate origin says
// so through [WithCORSOrigins], which is an explicit act rather than a
// side effect of registering a client.
func buildInteractionOriginAllowlist(cfg *config) (*csrf.Allowlist, error) {
	return newOriginAllowlist(baseAllowedOrigins(cfg), "interaction csrf allowlist construction failed")
}

// baseAllowedOrigins returns the [WithCORSOrigins] entries plus the OP's own
// canonical origin. An issuer that fails canonicalisation is skipped; a
// malformed issuer is rejected earlier by config.validate.
func baseAllowedOrigins(cfg *config) []string {
	origins := append([]string(nil), cfg.corsOrigins...)
	if origin, oerr := csrf.CanonicalOrigin(cfg.issuer); oerr == nil {
		origins = append(origins, origin)
	}
	return origins
}

// newOriginAllowlist builds the allowlist, wrapping a construction failure
// as a configuration error carrying description.
func newOriginAllowlist(origins []string, description string) (*csrf.Allowlist, error) {
	allow, err := csrf.NewAllowlist(origins)
	if err != nil {
		return nil, newConfigurationError(description, err)
	}
	return allow, nil
}

// buildOriginAllowlist composes the cross-origin allowlist consumed by the
// strict CORS layer. The list is the union of:
//
//   - explicit entries from [WithCORSOrigins] (cfg.corsOrigins);
//   - the OP's own canonical origin derived from cfg.issuer, so same-origin
//     fetches from the OP's hosted login UI never need to be enumerated;
//   - the canonical origin of every redirect_uri attached to a
//     [WithStaticClients] entry. SPAs commonly post to /token and /userinfo
//     from the same origin that hosts their `redirect_uri` callback page,
//     so admitting that origin keeps the CORS allowlist in lock-step with
//     the registered redirect URIs without forcing the embedder to repeat
//     them in [WithCORSOrigins]. Dynamically-registered clients are not
//     covered here; their origins must be enumerated through
//     [WithCORSOrigins] (or a future per-request CORS hook).
//
// The helper is idempotent: it tolerates a nil/empty list (= "deny all
// cross-origin", the safe default) and silently skips an issuer that fails
// canonicalisation (a malformed issuer is rejected earlier by config.validate,
// so the skip path is defensive only). Redirect URIs that fail canonicalisation
// (custom schemes such as `com.example.app:/cb`, opaque URIs, …) are skipped
// silently — the option layer already validated them at registration time and
// the allowlist only cares about web-style http(s) origins anyway.
func buildOriginAllowlist(cfg *config) (*csrf.Allowlist, error) {
	allowOrigins := baseAllowedOrigins(cfg)
	for i := range cfg.staticClients {
		for _, ru := range cfg.staticClients[i].RedirectURIs {
			origin, oerr := csrf.CanonicalOrigin(ru)
			if oerr != nil {
				// Non-web schemes (e.g. native-app custom schemes) are
				// fine on the redirect path but have no origin in the
				// CORS sense; skip them silently.
				continue
			}
			allowOrigins = append(allowOrigins, origin)
		}
	}
	return newOriginAllowlist(allowOrigins, "csrf allowlist construction failed")
}

// authorizeRequestPolicy renders the profile-conditional requirements
// [authorize.Request.Validate] enforces. /authorize and /par are handed
// this one value rather than a policy each reassembles from its own
// flags: the two are consecutive gates on a single request, so a
// requirement honoured at only one of them lets /par mint a request_uri
// whose one-time value the client then spends on a request /authorize
// refuses. Building the policy once is what makes that divergence
// impossible to introduce — a new requirement is added here and both
// gates see it.
func authorizeRequestPolicy(cfg *config) authorize.Policy {
	return authorize.Policy{
		PKCERequired:          cfg.requirePKCE(),
		NonceRequired:         cfg.requireNonce(),
		StateOrNonceRequired:  cfg.requireStateOrNonce(),
		OpenIDScopeOptional:   cfg.openIDScopeOptional,
		PromptCreate:          cfg.promptCreateEnabled(),
		HTTPSRedirectRequired: cfg.requireHTTPSRedirectURI(),
		WebLoopbackRedirect:   cfg.allowLocalhostRedirectURIs,
	}
}

// promptCreateEnabled reports whether the OP accepts prompt=create: the
// LoginFlow declares a Registration step. [authorizeRequestPolicy] and
// [buildDiscoveryInput] both read it, so the value discovery advertises
// and the value /authorize accepts cannot diverge.
func (c *config) promptCreateEnabled() bool {
	return !nilcheck.IsNil(c.loginFlow.Registration)
}

// authorizeExtensionPolicy renders the gates that run once a request has
// validated — the JARM response_mode rules, RFC 9396
// authorization_details, the Grant Management draft parameters, the
// RFC 9449 §10.1 "dpop_jkt" commitment, and the End-User the request
// names — for the same two endpoints and for the same reason as
// [authorizeRequestPolicy]. keySet verifies an id_token_hint and is the
// set /end_session verifies its hint against.
//
// DPoPEnabled and JARMEnabled are read from the feature flags, not from
// the constructed verifier / signer. The answers agree by construction
// ([buildDPoPVerifier] and [buildJARMSigner] return nil exactly when
// their flag is off), but neither endpoint holds both objects —
// /authorize never verifies a DPoP proof and /par never signs a
// response — so the flag is the only form of the question both can ask.
func authorizeExtensionPolicy(cfg *config, keySet *keys.Set) authorize.ExtensionPolicy {
	return authorize.ExtensionPolicy{
		AuthorizationDetailTypes:      authorizationDetailRegistry(cfg),
		RestrictDetailLocations:       cfg.restrictDetailLocations(),
		GrantManagementEnabled:        cfg.grantManagementEnabled,
		GrantManagementActions:        grantManagementActionSet(cfg),
		GrantManagementActionRequired: cfg.grantManagementActionRequired,
		DPoPEnabled:                   featureEnabled(cfg.features, feature.DPoP),
		JARMEnabled:                   featureEnabled(cfg.features, feature.JARM),
		JARMResponseModeRequired:      cfg.requireJARMResponseMode(),
		IDTokenHintKeys:               keySet,
		Issuer:                        cfg.issuer,
	}
}

// buildDPoPVerifier constructs the RFC 9449 verifier when the [feature.DPoP]
// flag is enabled, returning nil when the feature is off so call sites
// can use a simple non-nil check to gate DPoP enforcement. The
// (*dpop.Verifier, error) signature returns (nil, nil) on the
// "feature off" path on purpose: callers branch on the verifier's
// nilness, never on the error, so introducing a sentinel for the
// "no verifier needed" case would only obscure the wiring.
//
//nolint:nilnil // (nil, nil) is the documented "DPoP not enabled" signal.
func buildDPoPVerifier(cfg *config) (*dpop.Verifier, error) {
	if !featureEnabled(cfg.features, feature.DPoP) {
		return nil, nil
	}
	v, err := dpop.NewVerifier(dpop.VerifierConfig{
		JTIs:   cfg.substores().ConsumedJTIs(),
		Clock:  cfg.clock,
		Nonces: cfg.dpopNonces, // nil leaves the §8 / §9 gate disabled.
		// Emitter is threaded so a future opt-in to the
		// AllowLooseMethodCase bridge surfaces the
		// dpop.loose_method_case_admitted audit signal through
		// the OP's normal emission chain. Today the verifier
		// runs in strict mode unless the embedder rebuilds it
		// directly, so the event is only observable when a
		// future option flips the flag — wiring the emitter
		// up-front avoids a partial wiring at that point.
		Emitter: cfg.effectiveAuditEmitter(),
	})
	if err != nil {
		return nil, newConfigurationError("DPoP verifier construction failed", err)
	}
	return v, nil
}

// buildMTLSVerifier constructs the RFC 8705 verifier when the
// [feature.MTLS] flag is enabled. The shape mirrors
// [buildDPoPVerifier]: nil verifier means "feature off" everywhere
// downstream, and the (*mtls.Verifier, error) signature returns
// (nil, nil) on that path on purpose.
//
// When the embedder configured [WithMTLSProxy] the recorded
// [MTLSProxy] state is threaded into the verifier so the
// reverse-proxy header path is honoured. Embedders that did not call
// [WithMTLSProxy] get a zero value, which restricts the trust path to
// TLS handshakes terminated at the OP.
//
// [WithMTLSRootCAs] supplies the optional trust anchors: with a pool
// configured the verifier re-validates the chain of every client leaf
// it selects, which is the only chain check available in a deployment
// where a reverse proxy forwards the certificate in a header.
//
//nolint:nilnil // (nil, nil) is the documented "mTLS not enabled" signal.
func buildMTLSVerifier(cfg *config) (*mtls.Verifier, error) {
	if !featureEnabled(cfg.features, feature.MTLS) {
		return nil, nil
	}
	proxyCfg, err := cfg.mtlsProxyConfig()
	if err != nil {
		return nil, err
	}
	v, err := mtls.NewVerifier(mtls.VerifierConfig{
		Proxy:   proxyCfg,
		RootCAs: cfg.mtlsRootCAsPool(),
	})
	if err != nil {
		return nil, newConfigurationError("mTLS verifier construction failed", err)
	}
	return v, nil
}

// jarVerifiers carries one [jar.Verifier] per request-object use. The
// two share the JWKS resolver, the consumed-JTI store and every
// profile-wide setting; they differ only in the constraints a profile
// scopes to one endpoint family, so a CIBA-only MUST never reaches
// /authorize or /par. Both fields are nil when [feature.JAR] is off.
type jarVerifiers struct {
	// Authorize verifies request objects at /authorize and /par.
	Authorize *jar.Verifier
	// CIBA verifies signed authentication requests at /bc-authorize.
	CIBA *jar.Verifier
}

// buildJARVerifiers constructs the JAR verifiers when the [feature.JAR]
// flag is enabled. The shape mirrors [buildDPoPVerifier] /
// [buildMTLSVerifier]: nil verifiers mean "feature off" everywhere
// downstream.
//
// The verifiers use the default JWKS resolver over
// [config.relyingPartyJWKS]: the client's inline [op/store.Client.JWKs]
// or its [op/store.Client.JWKsURI], whichever is the one registered.
func buildJARVerifiers(cfg *config, encSet *keys.EncryptionSet) (jarVerifiers, error) {
	if !featureEnabled(cfg.features, feature.JAR) {
		return jarVerifiers{}, nil
	}
	// FAPI 2.0 Message Signing §5.3.1 mandates "nbf" and a request-object
	// lifetime no longer than 60 minutes: exp at most 60 minutes after
	// nbf, and nbf at most 60 minutes in the past. FAPI-CIBA §5.2.2 sets
	// the same lifetime. The FAPI 2.0 Security Profile is silent, and
	// Baseline takes the same bound so request objects follow one rule.
	//
	// MaxAge is the third arm of the same window and must be raised in
	// step with MaxLifetime: it caps how old "iat" may be, and the
	// verifier's own default (10 minutes) is far tighter than the 60
	// minutes the profile grants. Left unset, a request object minted
	// 30 minutes ago — conformant by §5.3.1's own arithmetic, exp still
	// in the future — would be refused as stale. [profile.MaxRequestObjectAge]
	// carries the per-profile value; the largest active profile's bound
	// wins, and a zero leaves the verifier default in place for
	// non-FAPI deployments.
	var (
		fapi     bool
		fapiCIBA bool
		maxAge   time.Duration
	)
	for _, p := range cfg.profiles {
		if profile.IsFAPI(p) {
			fapi = true
		}
		if age := profile.MaxRequestObjectAge(p); age > maxAge {
			maxAge = age
		}
		if p == profile.FAPICIBA {
			fapiCIBA = true
		}
	}
	shared := cfg.relyingPartyJWKS()
	useShared := jar.ResolverOption(func(f *jar.Fetcher) {
		f.Fetcher = shared.WithFetchError(jar.ErrJWKSFetch)
	})
	// AllowMissingJTI stays true for /authorize and /par: RFC 9101 §6.1
	// marks "jti" as OPTIONAL on the wire, RFC 9101 §10.8 uses SHOULD
	// (not MUST) for AS-side jti tracking, and the FAPI 2.0 Security
	// Profile / Message Signing do not promote it to MUST either. The
	// OpenID Foundation Conformance Suite emits jti-less request objects
	// for fapi2-message-signing; the §10.8 replay-defence floor is kept
	// through the JTIs store, which the verifier consumes for every jti
	// it does see.
	authorizeCfg := jar.VerifierConfig{
		Issuer:             cfg.issuer,
		Resolver:           jar.NewDefaultResolver(cfg.clock, useShared),
		Clock:              cfg.clock,
		RequireNbf:         fapi,
		JTIs:               cfg.substores().ConsumedJTIs(),
		EncryptionResolver: jarEncryptionResolver(encSet),
		AllowMissingJTI:    true,
		MaxLifetime:        maxAge,
		MaxAge:             maxAge,
		AllowedAlgs:        cfg.clientSigningJOSEAlgs(),
	}
	// A FAPI profile holds /authorize to RFC 9101 §6.3 (request object
	// parameters only); plain OIDC keeps the Core §6.3.3 overlay, which
	// the OIDC conformance plans rely on.
	if fapi {
		authorizeCfg.AuthorizeMergeMode = jar.MergeObjectOnly
	}
	authorize, err := jar.NewVerifier(authorizeCfg)
	if err != nil {
		return jarVerifiers{}, newConfigurationError("JAR verifier construction failed", err)
	}
	// FAPI-CIBA §5.2.2 promotes jti and iat from OPTIONAL to MUST on the
	// backchannel authentication request object (OFCS CIBA-13 drives
	// "ensure-request-object-missing-jti-fails"). The profile governs
	// /bc-authorize only, so the requirement is confined to this use.
	cibaCfg := authorizeCfg
	cibaCfg.RequireIAT = fapiCIBA
	cibaCfg.AllowMissingJTI = !fapiCIBA
	ciba, err := jar.NewVerifier(cibaCfg)
	if err != nil {
		return jarVerifiers{}, newConfigurationError("JAR verifier construction failed", err)
	}
	return jarVerifiers{Authorize: authorize, CIBA: ciba}, nil
}

// jarEncryptionResolver returns the [jar.EncryptionResolver] backing
// the verifier's JWE seam. A nil [keys.EncryptionSet] yields a nil
// resolver — the documented "JWE off" signal in
// [jar.VerifierConfig.EncryptionResolver]; without
// [WithEncryptionKeyset] no encrypted request object can be honoured
// and the verifier surfaces [jar.ErrEncryptionUnsupported] uniformly.
//
// Returning the typed-nil interface from a typed-nil concrete value
// would defeat the nil-check at the consumer (the verifier inspects
// the interface against nil), so the wrapper compares the concrete
// pointer first.
//
//nolint:ireturn // adapter that maps a typed-nil pointer to an untyped-nil interface for the verifier nil-check.
func jarEncryptionResolver(encSet *keys.EncryptionSet) jar.EncryptionResolver {
	if encSet == nil {
		return nil
	}
	return encSet
}

// relyingPartyJWKS returns the one RP JWKS fetcher per Provider, built on
// first use. The JAR, private_key_jwt and outbound-encryption paths each
// read it through their own sentinel view, so a jwks_uri is cached and
// forced-refreshed once across all of them, under one SSRF posture:
// [WithAllowPrivateNetwork] ([OutboundJWKS]) lifts the deny-list and
// [WithJWKSHTTPTransport] supplies the transport.
func (c *config) relyingPartyJWKS() *rpjwks.Fetcher {
	if c.rpJWKS == nil {
		c.rpJWKS = rpjwks.New(rpjwks.Config{
			Clock:               c.clock,
			AllowPrivateNetwork: c.allowPrivateNetworkJWKS,
			OptIn:               optInJWKS,
			Logger:              c.logger,
			BaseTransport:       c.jwksHTTPTransport,
		})
	}
	return c.rpJWKS
}

// buildClientEncryptionResolver constructs the [clientencjwks.Resolver]
// that the four outbound-encryption response paths (id_token /
// userinfo / JARM / introspection) consult to translate a client's
// registered (alg, enc) pair into a [jose.EncryptionRecipient]. The
// resolver reads through [config.relyingPartyJWKS]. Construction is
// unconditional — a client that did not register encryption metadata
// surfaces [clientencjwks.ErrNoEncryptionConfigured] at request time
// and the consumer skips the JWE wrap, so the resolver only adds a
// constant-time sentinel check on the non-encryption path.
//
// [WithSupportedEncryptionAlgs] rides along as the policy, so a pair
// the deployment excluded yields no recipient and the response goes
// out unencrypted-or-refused rather than wrapped in an algorithm the
// operator ruled out.
func buildClientEncryptionResolver(cfg *config) *clientencjwks.Resolver {
	return clientencjwks.New(clientencjwks.Config{
		Fetcher: cfg.relyingPartyJWKS(),
		Policy:  cfg.jwePolicy(),
	})
}

type assertionVerifiers struct {
	Token       *clientauth.PrivateKeyJWTVerifier
	PAR         *clientauth.PrivateKeyJWTVerifier
	Introspect  *clientauth.PrivateKeyJWTVerifier
	Revoke      *clientauth.PrivateKeyJWTVerifier
	Device      *clientauth.PrivateKeyJWTVerifier
	Backchannel *clientauth.PrivateKeyJWTVerifier
}

// buildAssertionVerifiers constructs endpoint-scoped
// [clientauth.PrivateKeyJWTVerifier] instances for every endpoint that
// authenticates clients. All instances share the same JWKS resolver and
// consumed-JTI store. Token, introspection, revocation (shared with
// grant management) and device authorization accept {token endpoint
// URL, issuer}, the RFC 7523 §3 audience; only PAR and CIBA also accept
// their own endpoint URL, and an assertion addressed to either URL is
// refused everywhere else. An endpoint URL includes the endpoint's
// published mtls_endpoint_aliases entry; see [endpointURLs].
//
// The AS issuer remains accepted as an alias on every endpoint for FAPI
// 2.0 / RFC 7523bis compatibility. PAR additionally accepts the token
// endpoint URL: RFC 9126 §2 authenticates the PAR request as a token-
// endpoint client, so the token endpoint URL — the canonical
// client_assertion audience per RFC 7523 §3 / OIDC Core §9 — is a valid
// aud there. The directional protection is preserved: the token endpoint
// still does not accept the PAR-specific URL, and the shared consumed-JTI
// store blocks replay of a single assertion across endpoints. CIBA
// likewise accepts the token endpoint URL because CIBA Core 1.0 §7.1
// explicitly permits issuer, token endpoint URL, and backchannel
// authentication endpoint URL.
//
// Under [profile.RequiresIssuerAssertionAudience] every endpoint instead
// accepts only the issuer as a single string; see
// [buildAssertionVerifier].
func buildAssertionVerifiers(cfg *config, resolver clientauth.JWKSResolver) assertionVerifiers {
	token := append(endpointURLs(cfg, cfg.endpoints.Token, "token_endpoint"), cfg.issuer)
	par := append(endpointURLs(cfg, cfg.endpoints.PAR, "pushed_authorization_request_endpoint"), token...)
	backchannel := append(endpointURLs(cfg, cfg.endpoints.Backchannel, "backchannel_authentication_endpoint"), token...)
	return assertionVerifiers{
		Token:       buildAssertionVerifier(cfg, resolver, token),
		PAR:         buildAssertionVerifier(cfg, resolver, par),
		Introspect:  buildAssertionVerifier(cfg, resolver, token),
		Revoke:      buildAssertionVerifier(cfg, resolver, token),
		Device:      buildAssertionVerifier(cfg, resolver, token),
		Backchannel: buildAssertionVerifier(cfg, resolver, backchannel),
	}
}

// buildClientJWKSResolver constructs the client-key resolver every client
// authentication method that verifies against registered keys shares:
// private_key_jwt and self_signed_tls_client_auth. A jwks_uri client is
// fetched through [config.relyingPartyJWKS], so the SSRF gate and the
// JWKS transport apply to both.
func buildClientJWKSResolver(cfg *config) (*clientauth.StoreJWKSResolver, error) {
	resolver, err := clientauth.NewStoreJWKSResolver(cfg.clientStore())
	if err != nil {
		return nil, newConfigurationError("client JWKS resolver construction failed", err)
	}
	resolver.SetURLFetcher(&jar.Fetcher{Fetcher: cfg.relyingPartyJWKS().WithFetchError(jar.ErrJWKSFetch)})
	return resolver, nil
}

// buildCertificateVerifier constructs the RFC 8705 §2 client-certificate
// verifier every client-authenticating endpoint shares, or nil when
// [feature.MTLS] is off. It reads certificates through mtlsVerifier, the
// instance that also binds cnf.x5t#S256, so authentication and binding
// see the same certificate.
//
//nolint:ireturn // the endpoint Deps field is the interface; nil means "mTLS client authentication off".
func buildCertificateVerifier(mtlsVerifier *mtls.Verifier, resolver clientauth.JWKSResolver) clientauth.CertificateVerifier {
	if mtlsVerifier == nil {
		return nil
	}
	return &clientauth.MTLSVerifier{Certificates: mtlsVerifier, Resolver: resolver}
}

// buildAssertionVerifier builds the verifier of one endpoint. audiences is
// what the endpoint accepts outside the issuer-only profiles, its own URL
// first.
func buildAssertionVerifier(
	cfg *config,
	resolver clientauth.JWKSResolver,
	audiences []string,
) *clientauth.PrivateKeyJWTVerifier {
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver:     resolver,
		JTIStore:     cfg.substores().ConsumedJTIs(),
		Audience:     audiences[0],
		AuxAudiences: audiences[1:],
		Clock:        cfg.clock.Now,
		AllowedAlgs:  cfg.clientSigningJOSEAlgs(),
	}
	if cfg.requireIssuerAssertionAudience() {
		// FAPI 2.0 Security Profile §5.3.2.1: the issuer, as a string, on
		// every client-authenticating endpoint.
		v.Audience, v.AuxAudiences, v.SingleStringAudience = cfg.issuer, nil, true
	}
	return v
}

// jwtBearerDeps is the token-endpoint wiring of [WithJWTBearerGrant]:
// the three tokenendpoint.Deps fields, all nil when the grant is off.
type jwtBearerDeps struct {
	Verifier       *assertiongrant.Verifier
	ResolveSubject func(ctx context.Context, s assertiongrant.Subject) (string, error)
	AllowedClients func(issuer string) []string
}

// buildJWTBearerDeps constructs the assertion verifier once per Provider.
// Issuer keys resolve through [config.relyingPartyJWKS], so a JWKSURI
// shares the client jwks_uri cache and SSRF posture.
func buildJWTBearerDeps(cfg *config) (jwtBearerDeps, error) {
	g := cfg.jwtBearerGrant
	if g == nil {
		return jwtBearerDeps{}, nil
	}
	issuers := make([]assertiongrant.Issuer, len(g.Issuers))
	allowed := make(map[string][]string, len(g.Issuers))
	for i, iss := range g.Issuers {
		issuers[i] = assertiongrant.Issuer{
			Issuer:  iss.Issuer,
			JWKSURI: iss.JWKSURI,
			JWKS:    iss.JWKS,
			Profile: assertionProfileInternal(iss.Profile),
		}
		allowed[iss.Issuer] = iss.AllowedClients
	}
	v, err := assertiongrant.New(assertiongrant.Config{
		Issuers:           issuers,
		KeySource:         cfg.relyingPartyJWKS(),
		JTIs:              cfg.substores().ConsumedJTIs(),
		Clock:             cfg.clock,
		OPIssuer:          cfg.issuer,
		TokenEndpointURLs: endpointURLs(cfg, cfg.endpoints.Token, "token_endpoint"),
		AllowedAlgs:       cfg.clientSigningJOSEAlgs(),
	})
	if err != nil {
		return jwtBearerDeps{}, newConfigurationError("jwt-bearer assertion verifier construction failed", err)
	}
	resolve := g.ResolveSubject
	return jwtBearerDeps{
		Verifier: v,
		ResolveSubject: func(ctx context.Context, s assertiongrant.Subject) (string, error) {
			return resolve(ctx, AssertionSubject(s))
		},
		AllowedClients: func(issuer string) []string { return allowed[issuer] },
	}, nil
}

// idjagGrantProfileEnabled reports whether the jwt-bearer grant trusts
// at least one issuer under [AssertionProfileIDJAG].
func (c *config) idjagGrantProfileEnabled() bool {
	if c.jwtBearerGrant == nil {
		return false
	}
	for _, iss := range c.jwtBearerGrant.Issuers {
		if iss.Profile == AssertionProfileIDJAG {
			return true
		}
	}
	return false
}

// assertionProfileInternal maps the public profile onto the verifier's.
func assertionProfileInternal(p AssertionProfile) assertiongrant.Profile {
	if p == AssertionProfileIDJAG {
		return assertiongrant.ProfileIDJAG
	}
	return assertiongrant.ProfileJWT
}

// endpointURLs returns the URLs that name endpoint: the absolute URL
// discovery advertises for it and, when the embedder published one, its
// RFC 8705 mtls_endpoint_aliases entry under metadataName. A DPoP proof's
// "htu" and an assertion's "aud" are compared against these rather than the
// reconstructed request URL, which keeps both independent of proxy headers.
func endpointURLs(cfg *config, endpoint, metadataName string) []string {
	out := []string{absoluteEndpointURL(cfg, endpoint)}
	if alias := cfg.discoveryMetadata.MTLSEndpointAliases[metadataName]; alias != "" {
		out = append(out, alias)
	}
	return out
}

// absoluteEndpointURL composes the OP's issuer with the mount prefix
// and the named endpoint, producing the canonical absolute URL the
// JOSE assertion verifier expects in the "aud" claim. The helper
// mirrors the discovery builder's joining logic so the audience the
// verifier accepts is byte-for-byte identical to the value
// /.well-known/openid-configuration advertises.
func absoluteEndpointURL(cfg *config, endpoint string) string {
	issuer := cfg.issuer
	for len(issuer) > 0 && issuer[len(issuer)-1] == '/' {
		issuer = issuer[:len(issuer)-1]
	}
	prefix := cfg.mountPrefix
	if prefix == "/" {
		prefix = ""
	}
	for len(prefix) > 0 && prefix[len(prefix)-1] == '/' {
		prefix = prefix[:len(prefix)-1]
	}
	if len(endpoint) > 0 && endpoint[0] != '/' {
		endpoint = "/" + endpoint
	}
	return issuer + prefix + endpoint
}

// buildJARMSigner constructs the JARM signer when the [feature.JARM]
// flag is enabled. The shape mirrors [buildDPoPVerifier] /
// [buildMTLSVerifier]: nil means "feature off" everywhere downstream,
// and the (*jarm.Signer, error) signature returns (nil, nil) on that
// path on purpose.
//
// The signer reuses the OP's active id_token / access_token signing
// key. The OP signs with one algorithm and the JARM spec accepts it
// without negotiation, so a separate keyset would only duplicate state
// without adding security.
//
//nolint:nilnil // (nil, nil) is the documented "JARM not enabled" signal.
func buildJARMSigner(cfg *config, keySet *keys.Set) (*jarm.Signer, error) {
	if !featureEnabled(cfg.features, feature.JARM) {
		return nil, nil
	}
	signer, err := jarm.NewSigner(jarm.SignerConfig{
		Key:    tokens.FromInternalEntry(keySet.Active()),
		Issuer: cfg.issuer,
		Clock:  cfg.clock,
	})
	if err != nil {
		return nil, newConfigurationError("JARM signer construction failed", err)
	}
	return signer, nil
}

// buildSessionMachinery constructs the cookie codec and chooser-group
// session manager shared by /authorize and /end_session. Splitting the
// helper out keeps the two mount sites in lock-step: a future change
// to the cookie key derivation, the codec configuration, or the idle
// TTL applies uniformly to every endpoint that touches the session
// cookie.
func buildSessionMachinery(cfg *config) (*cookie.Codec, *sessions.Manager, error) {
	cookieCodec, err := cookie.NewCodec(cfg.cookieKeys[0], cfg.cookieKeys[1:]...)
	if err != nil {
		return nil, nil, newConfigurationError("cookie codec rejected configured keys", err)
	}
	sessCodec, err := sessions.NewCodec(cookieCodec)
	if err != nil {
		return nil, nil, newConfigurationError("sessions codec construction failed", err)
	}
	sessMgr, err := sessions.NewManager(sessions.Config{
		Codec: sessCodec,
		Store: cfg.substores().Sessions(),
		Clock: cfg.clock.Now,
	})
	if err != nil {
		return nil, nil, newConfigurationError("sessions manager construction failed", err)
	}
	return cookieCodec, sessMgr, nil
}

// buildBackchannelCoordinator constructs the [backchannel.Coordinator]
// the /end_session handler dispatches to after the session is
// terminated. The coordinator is always wired. It reads at most one
// keyset-paginated page of distinct grant client IDs and short-circuits when
// no RP has registered a backchannel_logout_uri, bounding registry lookups
// even when the subject has many grant rows.
//
// The OP signs Logout Tokens with the active OP signing key, sharing
// the rotation lifecycle with id_tokens. The HTTP transport defaults
// to an internal client with [backchannel.DefaultTimeout] applied;
// embedders that need shared instrumentation override it through
// [WithBackchannelLogout].
func buildBackchannelCoordinator(cfg *config, keySet *keys.Set) (*backchannel.Coordinator, error) {
	grants, ok := cfg.substores().Grants().(store.GrantClientLister)
	if !ok {
		return nil, newConfigurationError("Store.Grants() must implement store.GrantClientLister "+
			"because a grant that mounts the browser authorize endpoint is enabled", nil)
	}
	active := keySet.Active()
	deliverer := backchannel.NewHTTPDeliverer(cfg.backchannelLogoutTimeout)
	if cfg.backchannelLogoutTransport != nil {
		deliverer.Client = &http.Client{Transport: cfg.backchannelLogoutTransport}
	}
	// The deliverer's SSRF gate refuses loopback / private-network
	// destinations by default. The two opt-ins widen it by different
	// amounts, and the difference is load-bearing: the dev opt-in
	// releases loopback alone so the in-process examples and CI
	// fixtures can POST a logout token at a stub RP bound to
	// 127.0.0.1, matching both its own godoc and the registration
	// validator's accept-set, while
	// [WithAllowPrivateNetwork] ([OutboundBackchannel]) carries the wider
	// service-mesh meaning and is the only way to reach RFC 1918
	// space.
	deliverer.AllowLoopbackNetwork = cfg.allowInsecureBackchannelLogoutForDev
	deliverer.AllowPrivateNetwork = cfg.BackchannelAllowsPrivateNetwork()
	deliverer.OptIn = optInBackchannel
	coord, err := backchannel.NewCoordinator(backchannel.Config{
		Issuer:                   cfg.issuer,
		Signing:                  tokens.FromInternalEntry(active),
		Clients:                  cfg.clientStore(),
		Grants:                   grants,
		SubjectProjector:         subjectProjectorFor(cfg),
		Deliverer:                deliverer,
		Emitter:                  cfg.effectiveAuditEmitter(),
		Logger:                   cfg.logger,
		Clock:                    cfg.clock,
		SessionDurabilityPosture: backchannelPostureFor(cfg.effectiveSessionDurabilityPosture()),
		FanOutBudget:             cfg.backchannelFanOutBudget,
	})
	if err != nil {
		return nil, newConfigurationError("back-channel logout coordinator construction failed", err)
	}
	// Recorded on the config so [Provider.Shutdown] drains the very
	// instance the /end_session handler dispatches to. The fan-out is
	// detached from the request, so nothing else would wait for it.
	cfg.backchannelCoordinator = coord
	return coord, nil
}

// subjectProjectorFor returns the configured subject projector, or nil
// when no subject generator is registered.
func subjectProjectorFor(cfg *config) func(ctx context.Context, raw string, client *store.Client) (string, error) {
	if cfg.subjectGeneratorSource == "" {
		return nil
	}
	return buildSubjectProjector(cfg)
}

// backchannelPostureFor projects the public
// [SessionDurabilityPosture] enum onto the internal
// [backchannel.SessionDurabilityPosture] enum. The two carry the
// same semantics; the type duplication exists only because the
// internal package cannot import op (one-way import graph) and the
// public type must live alongside the option that records it.
func backchannelPostureFor(p SessionDurabilityPosture) backchannel.SessionDurabilityPosture {
	if p == SessionDurabilityDurable {
		return backchannel.PostureDurable
	}
	return backchannel.PostureVolatile
}

// buildOrchestrator constructs the [authn.Orchestrator] the
// /interaction handler drives. The function returns nil without an
// error when no [LoginFlow] has been registered: deployments
// running only non-interactive grants (client_credentials, refresh
// against an externally-issued code) do not need the chain runner,
// and the handler treats a nil orchestrator as "interaction
// disabled".
//
// The orchestrator's Interaction list is the registered
// [WithInteractions] slice prepended with the built-in consent
// interaction. Prepending preserves user-extension ordering relative
// to consent: consent always runs first at [TriggerAfterAuthn] so the
// authorize-code mint observes the approved scope subset before any
// user-extension can short-circuit the chain.
//
// sessMgr is the chooser-group session manager. When non-nil, the
// built-in account chooser is registered alongside consent and
// runs at [TriggerBeforeAuthn] for /authorize requests whose hint
// matrix routed to the chooser. A nil sessMgr (e.g., chains that
// do not reach the authorize endpoint) suppresses the chooser
// registration; the orchestrator continues to run consent and any
// user-extension interactions.
func buildOrchestrator(cfg *config, sessMgr *sessions.Manager) (*authn.Orchestrator, error) {
	if !cfg.loginFlowSet {
		return nil, nil //nolint:nilnil // documented "no orchestrator configured" sentinel
	}
	stateRefCurrent, stateRefPrevious := deriveStateRefSigningKeys(cfg.cookieKeys)
	signer, err := authn.NewStateRefSigner(stateRefCurrent, stateRefPrevious...)
	if err != nil {
		return nil, newConfigurationError("stateref signer construction failed", err)
	}
	compiled, err := compileLoginFlow(cfg.loginFlow, cfg)
	if err != nil {
		// projectStepToFlow / authn.CompileLoginFlow already
		// produce typed *Error / contextual messages; wrap only
		// non-typed errors here so the outer message stays
		// compact.
		var typed *Error
		if errors.As(err, &typed) {
			return nil, typed
		}
		return nil, newConfigurationError("WithLoginFlow: "+err.Error(), err)
	}
	catalog := consentCatalog(cfg.scopes)
	interactions := buildBuiltInInteractions(cfg, catalog, sessMgr)
	orch, err := authn.New(authn.Config{
		Interactions:   interactions,
		RequiredScopes: authn.NewRequiredScopes(catalog),
		Observers:      cfg.loginObservers,
		AuditEmitter:   cfg.effectiveAuditEmitter(),
		StateRefSigner: signer,
		LoginFlow:      compiled,
		Users:          cfg.effectiveUserStore(),
		Logger:         cfg.logger,
	})
	if err != nil {
		return nil, newConfigurationError("authn orchestrator construction failed", err)
	}
	return orch, nil
}

// buildBuiltInInteractions prepends the library-built-in interactions
// to the user-supplied [WithInteractions] slice. Today the built-ins
// are the consent screen and (when sessMgr is non-nil) the account
// chooser. [authn.New] de-duplicates by [Interaction.Name] and keeps
// the first occurrence, so the built-ins win; [config.validateInteractions]
// therefore rejects a user extension named "consent" or "chooser".
func buildBuiltInInteractions(cfg *config, catalog []interaction.ConsentScope, sessMgr *sessions.Manager) []Interaction {
	out := make([]Interaction, 0, len(cfg.interactions)+2)
	out = append(out, consent.New(catalog))
	if sessMgr != nil {
		out = append(out, chooser.New(sessMgr, cfg.effectiveUserStore(), cfg.logger))
	}
	out = append(out, cfg.interactions...)
	return out
}

// enabledGrantWireNames projects the configured grants onto their wire
// grant_type values: the built-ins selected by [WithGrants] followed by
// every registered custom grant name.
//
// One projection feeds both the discovery document's
// grant_types_supported and the token endpoint's dispatch gate.
// Advertising a set the endpoint does not accept, or accepting one it
// does not advertise, is the drift the shared helper exists to prevent.
//
// Custom grant_types follow the built-ins so RFC 8414 §2 ordering
// preserves the spec-defined wires at the head of the list. The
// dispatcher rejected built-in collisions at registration time, so the
// append cannot create a duplicate entry.
func enabledGrantWireNames(cfg *config) []string {
	customNames := customGrantNamesFor(cfg)
	out := make([]string, 0, len(cfg.grants)+len(customNames))
	for _, g := range cfg.grants {
		out = append(out, g.String())
	}
	return append(out, customNames...)
}

// buildDiscoveryInput converts the public [config] to the internal
// [discovery.Input] the discovery builder consumes.
func buildDiscoveryInput(cfg *config, scopes *scoperegistry.Registry, locales *i18n.Resolver) discovery.Input {
	grantStrings := enabledGrantWireNames(cfg)
	uiLocales := cfg.discoveryMetadata.UILocalesSupported
	if len(uiLocales) == 0 && locales != nil && grantsRequireAuthorizeEndpoint(cfg.grants) {
		// Only an OP with /authorize advertises a default: elsewhere no
		// sign-in request carries ui_locales.
		// Fall back to the registered locale set so the resolver and
		// the discovery surface stay in lock-step: the OP advertises
		// every tag for which a bundle has been registered (seed +
		// [WithLocaleBundle]). Embedders that need an explicit list — e.g.
		// hiding a locale they ship internally but do not expose to
		// RPs — keep the override path through [WithDiscoveryMetadata].
		available := locales.Available()
		if len(available) > 0 {
			uiLocales = make([]string, len(available))
			for i, t := range available {
				uiLocales[i] = string(t)
			}
		}
	}
	return discovery.Input{
		Issuer:      cfg.issuer,
		MountPrefix: cfg.mountPrefix,
		SigningAlg:  string(cfg.issuingAlg()),
		Endpoints: discovery.EndpointPaths{
			JWKS:                cfg.endpoints.JWKS,
			Authorize:           cfg.endpoints.Authorize,
			Token:               cfg.endpoints.Token,
			UserInfo:            cfg.endpoints.UserInfo,
			EndSession:          cfg.endpoints.EndSession,
			Introspect:          cfg.endpoints.Introspect,
			Revoke:              cfg.endpoints.Revoke,
			PAR:                 cfg.endpoints.PAR,
			Interaction:         cfg.endpoints.Interaction,
			Register:            cfg.endpoints.Register,
			DeviceAuthorization: cfg.endpoints.DeviceAuthorization,
			Backchannel:         cfg.endpoints.Backchannel,
			GrantManagement:     cfg.endpoints.GrantManagement,
		},
		Features:                           buildDiscoveryFeatures(cfg),
		DynamicRegistrationOpen:            cfg.dcr != nil && cfg.dcr.Open,
		GrantsSupported:                    grantStrings,
		ScopesSupported:                    scopes.PublicNames(),
		ProfileAllowedAuthMethods:          cfg.profileAllowedAuthMethodNames(),
		ClientSigningAlgs:                  cfg.clientSigningAlgs(),
		ClaimsParameterSupported:           cfg.claimsParameterSupported(),
		ClaimsSupported:                    cfg.claimsSupported,
		ACRValuesSupported:                 cfg.acrValuesSupportedCopy(),
		AuthorizationDetailsTypesSupported: cfg.authorizationDetailTypeNames(),
		RequirePAR:                         cfg.requirePAR() && featureEnabled(cfg.features, feature.PAR),
		RequireJARMResponseMode:            cfg.requireJARMResponseMode(),
		RequireSignedRequestObject:         cfg.requireSignedRequestObject(),
		GrantManagementEnabled:             cfg.grantManagementEnabled,
		GrantManagementActions:             cfg.grantManagementActionStrings(),
		GrantManagementActionRequired:      cfg.grantManagementActionRequired,
		PairwiseEnabled:                    cfg.pairwiseEnabled(),
		PromptCreate:                       cfg.promptCreateEnabled(),
		IDJAGGrantProfile:                  cfg.idjagGrantProfileEnabled(),
		IDJAGIssuance:                      cfg.idjagIssuancePolicy != nil,
		ClientIDMetadataDocuments:          cfg.cimd != nil,
		EncryptionAlgsSupported:            cfg.effectiveEncryptionAlgs(),
		EncryptionEncsSupported:            cfg.effectiveEncryptionEncs(),
		InboundEncryptionAlgsSupported:     cfg.inboundEncryptionAlgs(),
		Metadata: discovery.Metadata{
			ServiceDocumentation: cfg.discoveryMetadata.ServiceDocumentation,
			OPPolicyURI:          cfg.discoveryMetadata.OPPolicyURI,
			OPTermsOfServiceURI:  cfg.discoveryMetadata.OPTermsOfServiceURI,
			UILocalesSupported:   uiLocales,
			MTLSEndpointAliases:  cfg.discoveryMetadata.MTLSEndpointAliases,
			Extra:                cfg.discoveryMetadata.Extra,
		},
	}
}

// servedMetadata is the part of the discovery document a client's metadata is
// held against: what the enabled grants and features can serve.
func (c *config) servedMetadata() *discovery.Document {
	doc := discovery.Build(discovery.Input{
		Features:                       buildDiscoveryFeatures(c),
		GrantsSupported:                enabledGrantWireNames(c),
		SigningAlg:                     string(c.issuingAlg()),
		ProfileAllowedAuthMethods:      c.profileAllowedAuthMethodNames(),
		ClientSigningAlgs:              c.clientSigningAlgs(),
		EncryptionAlgsSupported:        c.effectiveEncryptionAlgs(),
		EncryptionEncsSupported:        c.effectiveEncryptionEncs(),
		InboundEncryptionAlgsSupported: c.inboundEncryptionAlgs(),
	})
	return &doc
}

// errGeneratedSubject reports a sub [identifier.Acceptable] refuses. Invalid
// bytes all encode as U+FFFD, so two users would share one sub at a client.
var errGeneratedSubject = &Error{
	Code: codeServerError,
	Description: "the subject generator returned a sub that begins or ends with white space, is longer than 255 characters, " +
		"or has a NUL byte or invalid UTF-8",
}

// buildSubjectProjector returns the closure that converts a recorded
// OP-internal subject into the "sub" a given client is served. The
// closure adapts the [SubjectGenerator] surface to the function-typed
// callback the internal packages receive so they do not import op.
//
// It is invoked when a subject leaves the OP, not when a grant is
// created: the grant and the authorization code record the OP-internal
// subject verbatim, and it is projected at token issuance, when an
// authorization or CIBA request names a subject, at end-session, for
// back-channel logout and for shared signals events. /userinfo and
// introspection answer with the "sub" recorded for the token and project
// only a record that has none. Keeping the recorded value unprojected is what lets
// prompt=none and silent renewal look a grant up by (subject,
// client_id); it also means the generator runs once per releasing
// request rather than once per grant.
//
// # Per-client dispatch (built-in pairwise)
//
// When [WithPairwiseSubject] is active, OIDC Core 1.0 §8 mandates that
// the OP MUST compute pairwise sub values only for clients that
// requested subject_type=pairwise; clients registered with
// subject_type=public (or with the field empty, which the registration
// endpoint defaults to "public") MUST receive a non-pairwise sub. The
// projector implements that dispatch: it consults
// [store.Client.SubjectType] (RFC 7591 §2 makes subject_type per-
// client metadata) and routes pairwise clients to the configured
// pairwise generator while routing every other client to the
// package-default UUIDv7 passthrough. This is what allows a single OP
// to serve a mixed tenant base where some clients want sector-scoped
// subjects and others want a stable global identifier.
//
// # Custom-generator passthrough
//
// When [WithSubjectGenerator] supplies a fully custom generator
// (anything other than the built-in pairwise wiring), the projector
// hands every client to that generator without per-client routing.
// Embedders that need bespoke dispatch (attribute-derived sub values,
// federated-identifier hashing, multi-strategy mixes) own the routing
// inside their own [SubjectGenerator] so they can read whatever client
// metadata their strategy requires.
//
// # Default install
//
// Without any subject option the projector hands every client to the
// UUIDv7 passthrough, so the OP-internal subject flows verbatim into
// the "sub" claim.
//
// # Errors
//
// A generator failure leaves the closure bridged onto the public error
// catalog (see bridgeSubjectError), so a sector that cannot be resolved
// reaches the issuance path as [ErrPairwiseSectorUnresolved] rather
// than as an op/subject sentinel no catalog entry names. A generated value
// that is not a usable sub fails with errGeneratedSubject. A store error a
// generator hands on stops matching the op/store sentinels here (see
// hideStoreSentinels); every other error keeps its identity.
func buildSubjectProjector(cfg *config) func(ctx context.Context, raw string, client *store.Client) (string, error) {
	// pick selects the generator for one client. With built-in pairwise
	// wiring it dispatches on the per-client subject_type: the pairwise
	// generator is the one the option recorded, and every other client
	// collapses onto the package default (UUIDv7 passthrough), which
	// keeps the verbatim wire shape for clients that did not opt in.
	gen := cfg.effectiveSubjectGenerator()
	pick := func(*store.Client) SubjectGenerator { return gen }
	if cfg.pairwiseEnabled() {
		pairwiseGen := cfg.subjectGenerator
		fallbackGen := defaultSubjectGenerator()
		pick = func(client *store.Client) SubjectGenerator {
			if client != nil && client.SubjectType == "pairwise" {
				return pairwiseGen
			}
			return fallbackGen
		}
	}
	return func(ctx context.Context, raw string, client *store.Client) (string, error) {
		sub, err := pick(client).Generate(ctx, SubjectGeneratorInput{
			InternalUserID: raw,
			Client:         client,
		})
		if err != nil {
			return "", hideStoreSentinels(bridgeSubjectError(err))
		}
		if !identifier.Acceptable(string(sub)) {
			return "", errGeneratedSubject
		}
		if cfg.pairwiseEnabled() {
			cfg.reportUnprovenSector(ctx, client)
		}
		return string(sub), nil
	}
}

// firstPartyClientSet materialises the [WithFirstPartyClients] slice
// into the O(1) lookup map the authorize endpoint consults on every
// request. The validator already rejects unknown ids and combinations
// with FAPI 2.0 profiles; the authorize endpoint additionally checks
// the Source of the client record it resolved, so a listed id later
// served by a dynamic or metadata-document record gets no skip. An
// empty slice yields a nil map so the downstream lookup short-circuits
// without allocating.
func firstPartyClientSet(cfg *config) map[string]struct{} {
	if len(cfg.firstPartyClients) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(cfg.firstPartyClients))
	for _, id := range cfg.firstPartyClients {
		out[id] = struct{}{}
	}
	return out
}

// buildDiscoveryFeatures composes the discovery feature flags from
// the configured [feature.Flag] set AND the cross-cutting fields that
// do not flow through [feature.Flag] (e.g. the device_code grant,
// gated on grant_types_supported and substore presence rather than a
// dedicated feature flag). The function is the single source of
// truth for "which optional surfaces does the OP advertise" so the
// discovery builder, the router, and the option-layer validators stay
// aligned.
func buildDiscoveryFeatures(cfg *config) discovery.Features {
	out := buildFeatures(cfg.features)
	out.DynamicRegistration = cfg.dcr != nil
	out.DeviceCodeGrant = cfg.grantEnabled(grant.DeviceCode)
	out.CIBAGrant = cfg.grantEnabled(grant.CIBA)
	out.EncryptionInbound = cfg.encryptionInboundEnabled()
	// The advertisement of /authorize, /end_session, response_types and
	// back-channel logout is derived from the very predicate that decides
	// whether the router mounts those handlers, so metadata and routing
	// table cannot disagree.
	out.AuthorizeEndpoint = grantsRequireAuthorizeEndpoint(cfg.grants)
	return out
}

// buildFeatures translates the configured feature flags into the
// [discovery.Features] booleans the discovery builder consumes.
func buildFeatures(flags []feature.Flag) discovery.Features {
	var out discovery.Features
	for _, f := range flags {
		switch f {
		case feature.PAR:
			out.PAR = true
		case feature.JAR:
			out.JAR = true
		case feature.JARM:
			out.JARM = true
		case feature.DPoP:
			out.DPoP = true
		case feature.MTLS:
			out.MTLS = true
		case feature.Introspect:
			out.Introspect = true
		case feature.Revoke:
			out.Revoke = true
		case feature.PKCE:
			// PKCE is always enabled in v1.0; the flag exists so the
			// caller can advertise it explicitly in discovery, which
			// is already the default. Nothing to do here.
		}
	}
	return out
}

// consentCatalog projects the public [Scope] catalogue onto the slim
// [interaction.ConsentScope] shape the consent screen renders. UI
// metadata that the SPA owns (Title, Icon, Category, I18n, Claims,
// AllowedClients) is dropped at the boundary; the consent prompt
// surfaces only the fields the design fixes.
func consentCatalog(scopes []Scope) []interaction.ConsentScope {
	out := make([]interaction.ConsentScope, 0, len(scopes))
	for _, s := range scopes {
		out = append(out, interaction.ConsentScope{
			Name:        s.Name,
			Description: s.Description,
			Required:    s.Required,
		})
	}
	return out
}
