package op

import (
	"log/slog"
	"slices"
	"strings"

	internallog "github.com/libraz/go-oidc-provider/internal/log"
	"github.com/libraz/go-oidc-provider/internal/proxy"
	"github.com/libraz/go-oidc-provider/internal/redact"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/profile"
)

// DefaultAccessTokenTTL is the lifetime applied to issued access
// tokens when the embedder does not call [WithAccessTokenTTL]. Five
// minutes sits comfortably under the 10-minute upper bound that
// FAPI 2.0 §3.1.9 imposes on profile-enabled deployments, so a
// caller who layers [WithProfile] on top of the defaults stays
// inside spec without further tuning.
//
// The canonical value lives in [timex.AccessTokenTTLDefault].
const DefaultAccessTokenTTL = timex.AccessTokenTTLDefault

// DefaultRefreshTokenTTL is the lifetime applied to issued refresh
// tokens when the embedder does not call [WithRefreshTokenTTL]. Thirty
// days mirrors the typical "long-lived but bounded" posture for
// authorization-code-derived refresh tokens; embedders facing
// stricter risk profiles can shorten it through the option.
//
// The canonical value lives in [timex.RefreshTokenTTLDefault]; this
// name is preserved for embedders that already reference the constant.
const DefaultRefreshTokenTTL = timex.RefreshTokenTTLDefault

// startupLog returns the logger for diagnostics emitted once while [New]
// runs: the supplied logger, else [slog.Default]. A config that skipped
// [config.applyDefaults] falls back to the operational logger.
func (c *config) startupLog() *slog.Logger {
	if c.startupLogger != nil {
		return c.startupLogger
	}
	return c.logger
}

// applyDefaults fills in optional fields with their library defaults.
func (c *config) applyDefaults() {
	// An undeclared profile runs the same path as an explicit one.
	if len(c.profiles) == 0 {
		c.profiles = []profile.Profile{profile.OAuth21}
	}
	if c.clock == nil {
		c.clock = timex.SystemClock
	}
	if c.logger == nil {
		// Same redaction wrapping as [WithLogger] applies to a supplied logger.
		c.startupLogger = slog.New(redact.WrapHandler(slog.Default().Handler()))
		c.logger = slog.New(internallog.DiscardHandler{})
		c.loggerDefaulted = true
	} else {
		c.startupLogger = c.logger
	}
	// auditLogger has no fall-back default of its own: when
	// [WithAuditLogger] is unset, [effectiveAuditLogger] returns the
	// operational logger installed above, whose discard handler drops
	// every record. Defaulting auditLogger here would pin it and stop
	// audit lines following a later-supplied [WithLogger] — the two
	// loggers stay structurally separate.
	if c.mountPrefix == "" {
		c.mountPrefix = "/oidc"
	}
	defaults := defaultEndpoints()
	c.endpoints = defaults.merge(c.endpoints)
	if !c.uiSet {
		// HTMLUI{} cannot fail validation; it carries no input.
		c.ui, _ = HTMLUI{}.ui()
	}
	// SPAUI leaves the driver nil; the authorize endpoint then serves JSON.
	c.interactionD = c.ui.driver
	c.resolveGrants()
	c.dropUnreachableDefaults()
	c.fillStandardScopes()
	c.applyRegistrationDefaults()
	if c.defaultLocale == "" {
		c.defaultLocale = LocaleEnglish
	}
	if c.accessTokenTTL == 0 {
		c.accessTokenTTL = DefaultAccessTokenTTL
	}
	if c.refreshTokenTTL == 0 {
		c.refreshTokenTTL = DefaultRefreshTokenTTL
	}
	c.applyProfileAnyOfDefaults()
}

// applyProfileAnyOfDefaults auto-enables the canonical default member
// of every disjunctive profile constraint ([profile.RequiredAnyOf])
// when the embedder did not already pick one. The canonical example
// is FAPI 2.0 §3.1.4's "DPoP OR mTLS" sender-constrained-token rule:
// when neither feature is configured, [profile.RequiredAnyOf] returns
// {{DPoP, MTLS}} and this fill-in selects DPoP because it has no
// infrastructure prerequisite (mTLS requires terminator passthrough
// of the client certificate). An embedder who wants mTLS calls
// [WithFeature](MTLS) and the loop here treats the AnyOf as already
// satisfied — DPoP is NOT added on top.
//
// The fill runs after every option has been applied, so the order in
// which the embedder lists [WithFeature] and [WithProfile] does not
// affect the outcome: an explicit MTLS opt-in suppresses the DPoP
// default regardless of whether it precedes or follows the profile.
//
// Profiles that mandate additional plumbing on top of DPoP (e.g.
// FAPI 2.0 Message Signing's WithDPoPNonceSource requirement) still
// surface their gating error from [config.validate] when the support
// is missing; the auto-enable only chooses the default sender-binding
// mechanism, not the surrounding wiring.
func (c *config) applyProfileAnyOfDefaults() {
	for _, p := range c.profiles {
		for _, anyOf := range profile.RequiredAnyOf(p) {
			c.fillAnyOfDefault(anyOf)
		}
	}
}

// fillAnyOfDefault appends the canonical default member of one
// disjunctive constraint when the embedder has not already enabled
// any member. Empty groups and groups whose first member is invalid
// are no-ops; the caller iterates over every group reported by
// [profile.RequiredAnyOf].
func (c *config) fillAnyOfDefault(anyOf []feature.Flag) {
	if len(anyOf) == 0 {
		return
	}
	for _, member := range anyOf {
		if featureEnabled(c.features, member) {
			return
		}
	}
	defaultFlag := anyOf[0]
	if !defaultFlag.IsValid() {
		return
	}
	c.features = append(c.features, defaultFlag)
}

// applyRegistrationDefaults fills in [DynamicRegistration] zero-value
// fields with their library defaults. The fill is only performed when
// [WithDynamicRegistration] was invoked; the function is otherwise a
// no-op so that [config.validate] can still distinguish "feature not
// configured" from "feature configured with explicit zero".
func (c *config) applyRegistrationDefaults() {
	if c.dcr == nil {
		return
	}
	if c.dcr.IATTTL == 0 {
		c.dcr.IATTTL = timex.RegistrationIATTTLDefault
	}
	if c.dcr.IATUses == 0 {
		c.dcr.IATUses = defaultIATUses
	}
	if c.dcr.AllowedGrantTypes == nil {
		c.dcr.AllowedGrantTypes = defaultRegistrationGrantTypes()
	}
	if c.dcr.AllowedResponseTypes == nil {
		c.dcr.AllowedResponseTypes = defaultRegistrationResponseTypes()
	}
}

// fillStandardScopes appends a built-in entry for every OIDC standard
// scope (openid, profile, email, address, phone, offline_access) that
// the caller has not already registered through [WithScope]. The
// built-in entries carry only the Name and Public: true; embedders who
// want translations or icons supply them by calling [WithScope] with a
// matching Name.
func (c *config) fillStandardScopes() {
	registered := make(map[string]struct{}, len(c.scopes))
	for _, s := range c.scopes {
		registered[s.Name] = struct{}{}
	}
	for _, name := range standardScopeNames {
		if _, ok := registered[name]; ok {
			continue
		}
		c.scopes = append(c.scopes, Scope{Name: name, Public: true})
	}
}

// standardScopeNames lists the OIDC standard scope identifiers the
// library always recognises. Order is the canonical OIDC §5.4 listing
// so the discovery document keeps a familiar shape when the embedder
// registers no custom scopes.
//
//nolint:gochecknoglobals // closed enumeration; declared once and treated as a constant lookup table.
var standardScopeNames = []string{
	string(ScopeNameOpenID),
	string(ScopeNameProfile),
	string(ScopeNameEmail),
	string(ScopeNameAddress),
	string(ScopeNamePhone),
	string(ScopeNameOfflineAccess),
}

// isStandardScope reports whether name is one of the OIDC standard
// scope identifiers. Used by [config.validate] to enforce the rule
// that standard scopes cannot be registered with Public: false.
func isStandardScope(name string) bool {
	for _, n := range standardScopeNames {
		if n == name {
			return true
		}
	}
	return false
}

// resolveGrants assembles the final grant set from the two ways an
// embedder can reach it: the wholesale [WithGrants] list and the
// per-grant opt-in options ([WithCIBAGrant], [WithDeviceCodeGrant],
// [WithJWTBearerGrant]) that also wire the grant's collaborators.
//
// The base is the [WithGrants] list when it was supplied, and the
// authorization_code + refresh_token default otherwise. Per-grant
// opt-ins are then layered on top. Both halves matter:
//
//   - Layering rather than replacing means adding CIBA or the device
//     grant to an existing OP cannot silently withdraw the
//     authorization-code flow. Before this resolution ran here, the
//     opt-in options appended to an empty slice during option
//     application, which made the default fill-in below see a
//     non-empty set and skip — so an OP configured with nothing but
//     WithCIBAGrant served the CIBA grant and nothing else.
//   - Resolving after every option has been applied makes the result
//     order-independent, matching the contract [WithProfile]'s
//     auto-enable already documents. [WithGrants] overwrites the
//     slice, so an opt-in applied before it used to be discarded and
//     the same pair of options produced different providers depending
//     on the order they were written in.
func (c *config) resolveGrants() {
	if !c.grantsSet {
		c.grants = []grant.Type{grant.AuthorizationCode, grant.RefreshToken}
	}
	for _, opt := range []struct {
		enabled bool
		grant   grant.Type
	}{
		{c.deviceCodeGrantEnabled, grant.DeviceCode},
		{c.cibaGrantEnabled, grant.CIBA},
		{c.jwtBearerGrant != nil, grant.JWTBearer},
	} {
		if !opt.enabled || slices.Contains(c.grants, opt.grant) {
			continue
		}
		c.grants = append(c.grants, opt.grant)
	}
}

// dropUnreachableDefaults turns off what a profile or [WithDefaults] turned on
// but the resolved grant set cannot use, so that the OP neither mounts nor
// advertises it. What the embedder set explicitly stays, for
// [config.validateAuthorizationCodeGrantRequired] to refuse.
func (c *config) dropUnreachableDefaults() {
	if grantsRequireAuthorizeEndpoint(c.grants) {
		return
	}
	implied := func(option string) bool { return !slices.Contains(c.needAuthorizationCode, option) }
	c.features = slices.DeleteFunc(c.features, func(f feature.Flag) bool {
		return needsAuthorizeEndpoint(f) && implied(withFeatureName(f))
	})
	if implied("WithClientIDMetadataDocuments") {
		c.cimd = nil
	}
	if implied("WithAuthorizationDetailTypes") && !c.detailTypesUsable() {
		c.authorizationDetailTypes = nil
	}
}

// emitPartialWiringWarnings logs one warning per registered option whose
// runtime wiring is intentionally partial but still accepted at
// construction time. Options that would mislead embedders into believing
// a feature is live are rejected in [config.validate] instead of being
// warned here.
func (c *config) emitPartialWiringWarnings() {
	log := c.startupLog()
	if log == nil {
		return
	}
	if c.allowInsecureBackchannelLogoutForDev {
		log.Warn(
			insecureOutboundOption(OutboundBackchannel)+" admits plain-http "+
				"loopback URLs for backchannel_logout_uri and lets the "+
				"deliverer POST a signed logout token at a loopback "+
				"address; never enable this in production",
			"option", insecureOutboundOption(OutboundBackchannel),
		)
	}
	if c.allowInsecureSharedSignalsPushForDev {
		log.Warn(
			insecureOutboundOption(OutboundSharedSignals)+" admits plain-http "+
				"and loopback push endpoints for shared-signals streams and "+
				"lets the push worker POST security event tokens there; "+
				"never enable this in production",
			"option", insecureOutboundOption(OutboundSharedSignals),
		)
	}
	if c.allowLocalhostRedirectURIs {
		msg := "WithAllowLocalhostRedirectURIs admits the textual \"localhost\" host in " +
			"redirect_uri and post_logout_redirect_uris, whose resolution can be " +
			"hijacked (RFC 8252 §8.3); keep it to native clients that listen on localhost"
		if c.requireHTTPSRedirectURI() {
			msg += "; it also lifts the active FAPI profile's refusal of loopback http " +
				"redirect URIs for web clients, which is for local development only"
		}
		log.Warn(msg, "option", "WithAllowLocalhostRedirectURIs")
	}
	if featureEnabled(c.features, feature.PKCE) {
		log.Warn(
			"WithFeature(feature.PKCE) has no effect: PKCE with S256 is always "+
				"available, and PKCE for confidential clients is required only "+
				"by default (OAuth 2.1) and by FAPI profiles; WithProfile(profile.OIDCCore) opts out",
			"option", "WithFeature",
		)
	}
	c.warnPlainHTTPIssuer()
	c.warnUnescapedIssuerPath()
	c.warnEveryAddressTrusted()
	c.warnUserStoreMismatch()
	c.infoMissingStoreCapabilities()
	c.warnSessionDurabilityMismatch()
	c.warnCaptchaOnScriptlessUI()
	c.warnEncryptionKidlessTrialCap()
	c.warnNoLogger()
	c.warnUnenabledSeedGrants()
	c.logPrivateNetworkReach()
}

// warnPlainHTTPIssuer reports an issuer served without TLS. Validation
// admits one only on a loopback host.
func (c *config) warnPlainHTTPIssuer() {
	if c.allowLocalhostIssuer {
		c.startupLog().Warn(
			"WithAllowLocalhostIssuerForDev is a development option: it admits the "+
				"textual \"localhost\" host in the issuer, whose resolution can be "+
				"hijacked; never enable this in production",
			"option", "WithAllowLocalhostIssuerForDev",
		)
		return
	}
	if strings.HasPrefix(c.issuer, "http://") {
		c.startupLog().Warn(
			"the issuer uses plain http on a loopback address, so tokens and "+
				"credentials travel without TLS; use it for local development "+
				"only and an https issuer everywhere else",
			"option", "WithIssuer",
		)
	}
}

// warnUnescapedIssuerPath reports an issuer whose path is no valid URL path as
// written. It is served unchanged, because clients and issued tokens hold it.
func (c *config) warnUnescapedIssuerPath() {
	_, rest, _ := strings.Cut(c.issuer, "://")
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return
	}
	issuerPath := rest[slash:]
	escaped := escapePath(issuerPath)
	if escaped == issuerPath {
		return
	}
	c.startupLog().Warn(
		"the issuer path has characters that a URL has to percent-encode, so the "+
			"issuer and the endpoint URLs published under it are not valid URIs and "+
			"a strict client may refuse them; the OP publishes them unchanged. The "+
			"valid spelling is a different issuer to every client and token",
		"option", "WithIssuer",
		"valid_spelling", strings.TrimSuffix(c.issuer, issuerPath)+escaped,
	)
}

// warnEveryAddressTrusted reports a [WithTrustedProxies] prefix that
// contains every address of its family. [WithMTLSProxy] refuses one.
func (c *config) warnEveryAddressTrusted() {
	prefixes, err := proxy.ParseCIDRs(c.trustedProxies)
	if err != nil {
		return // validateNetwork reported it.
	}
	if p, ok := proxy.EveryAddress(prefixes); ok {
		c.startupLog().Warn(
			"WithTrustedProxies contains "+p.String()+", so every peer of that address "+
				"family counts as a trusted proxy: X-Forwarded-* is honoured from any of "+
				"them, audit records and login rules see the connecting peer instead of "+
				"the client, and a peer can claim any address of the other family; list "+
				"the addresses of the proxies instead",
			"option", "WithTrustedProxies",
		)
	}
}

// warnSessionDurabilityMismatch reports an explicit Durable posture on a
// session store that says its sessions are volatile. The posture only
// labels audit events, so the declaration is kept (Redis with AOF is a
// legitimate case) and the mismatch is surfaced rather than rejected.
func (c *config) warnSessionDurabilityMismatch() {
	if !c.sessionDurabilityPostureSet || c.sessionDurabilityPosture != SessionDurabilityDurable {
		return
	}
	if durable, reported := c.sessionStoreDurable(); !reported || durable {
		return
	}
	c.startupLog().Warn(
		"WithSessionDurabilityPosture(SessionDurabilityDurable) is declared but the "+
			"session store reports that its sessions are on a volatile backend; "+
			"the posture only labels back-channel logout audit events",
		"option", "WithSessionDurabilityPosture",
	)
}

// warnCaptchaOnScriptlessUI reports a captcha challenge scheduled behind
// the built-in HTML interaction surface.
//
// [interaction.HTMLDriver] renders no client-side script, so it presents
// the captcha token field as a plain text input rather than mounting a
// provider widget. That keeps the challenge answerable — the alternative
// is an unfillable hidden field and a chain that aborts once the
// attempts run out — but it only produces a token the verifier accepts
// when the deployment's captcha is one a human can type. A widget-issued
// token (Turnstile, reCAPTCHA, hCaptcha) cannot be produced on this
// surface at all, and every request that reaches the challenge is
// refused for a reason no user can act on.
//
// The library cannot tell the two apart: [CaptchaVerifier] is opaque.
// The condition is therefore reported rather than rejected, so the
// deployments where a typed answer is the intended one keep working.
func (c *config) warnCaptchaOnScriptlessUI() {
	if !c.captchaScheduled() || !rendersWithoutScript(c.interactionD) {
		return
	}
	c.startupLog().Warn(
		"a StepCaptcha is scheduled in the LoginFlow but the interaction UI is the "+
			"built-in HTML driver, which renders no client-side script; the "+
			"token field is served as a plain text input, so a captcha whose "+
			"token comes from a browser widget cannot be answered there. "+
			"Configure WithUI with SPAUI or a DriverUI whose driver "+
			"mounts the provider's widget",
		"step", string(StepKindCaptcha),
	)
}

// passkeyScheduled reports whether a passkey step can be put in front of
// a user through the compiled login flow.
func (c *config) passkeyScheduled() bool {
	for _, step := range c.loginFlowSteps() {
		if step.Kind() == StepKindPasskey {
			return true
		}
	}
	return false
}

// captchaScheduled reports whether the [LoginFlow] schedules a
// [StepCaptcha] through its rules.
func (c *config) captchaScheduled() bool {
	for _, step := range c.loginFlowSteps() {
		if step.Kind() == StepKindCaptcha {
			return true
		}
	}
	return false
}

// rendersWithoutScript reports whether d is the built-in HTML driver,
// possibly behind the library's own template overlay. A driver the
// library did not write is assumed to be script-capable: its output is
// unknowable here, and warning about every custom driver would train
// the reader to ignore the line.
func rendersWithoutScript(d interaction.Driver) bool {
	switch v := d.(type) {
	case interaction.HTMLDriver, *interaction.HTMLDriver:
		return true
	case interaction.TemplateOverlayDriver:
		return rendersWithoutScript(v.Inner)
	case *interaction.TemplateOverlayDriver:
		return v != nil && rendersWithoutScript(v.Inner)
	default:
		return false
	}
}
