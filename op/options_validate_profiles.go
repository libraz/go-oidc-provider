package op

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/libraz/go-oidc-provider/internal/cibaendpoint"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/profile"
)

// profileOptionName returns the exported identifier an embedder passes to
// [WithProfile] ("profile.OAuth21"), for error and warning text. Wire
// output (discovery, audit) uses [profile.Profile.String].
func profileOptionName(p profile.Profile) string {
	switch p {
	case profile.OAuth21:
		return "profile.OAuth21"
	case profile.OIDCCore:
		return "profile.OIDCCore"
	case profile.FAPI2Baseline:
		return "profile.FAPI2Baseline"
	case profile.FAPI2MessageSigning:
		return "profile.FAPI2MessageSigning"
	case profile.FAPICIBA:
		return "profile.FAPICIBA"
	}
	return "profile.Profile(" + strconv.Itoa(int(p)) + ")"
}

// withProfileName renders "WithProfile(profile.X)" for error text.
func withProfileName(p profile.Profile) string {
	return "WithProfile(" + profileOptionName(p) + ")"
}

// isFAPI2Profile reports whether p is one of the FAPI 2.0 family
// profiles. Centralising the check lets future first-party / FAPI
// interactions extend the predicate without scattering profile
// enumerations across the option layer.
func isFAPI2Profile(p profile.Profile) bool {
	switch p {
	case profile.FAPI2Baseline, profile.FAPI2MessageSigning:
		return true
	case profile.OAuth21, profile.OIDCCore, profile.FAPICIBA:
		return false
	}
	return false
}

// validateClientIDMetadataDocuments refuses the profile combinations
// [WithClientIDMetadataDocuments] cannot serve. A FAPI profile presumes
// clients with pre-agreed keys and registration, which a self-asserted
// document client is not. A profile that drops the "none" method would
// leave only private_key_jwt document clients, which this library does
// not offer.
func (c *config) validateClientIDMetadataDocuments() error {
	if c.cimd == nil {
		return nil
	}
	for _, p := range c.profiles {
		if profile.IsFAPI(p) {
			return newConfigurationError("WithClientIDMetadataDocuments is incompatible with FAPI profile "+profileOptionName(p), nil)
		}
	}
	if p, ok := profileWithoutNoneAuth(c.profiles, profile.AllowedClientAuthMethods); ok {
		return newConfigurationError("WithClientIDMetadataDocuments requires the none client authentication method, which "+
			withProfileName(p)+" removes; private_key_jwt-only client ID metadata documents are not offered", nil)
	}
	return nil
}

// profileWithoutNoneAuth returns the first profile whose client
// authentication allow-list excludes "none". A nil list imposes no
// restriction.
func profileWithoutNoneAuth(profiles []profile.Profile, allowed func(profile.Profile) []string) (profile.Profile, bool) {
	for _, p := range profiles {
		methods := allowed(p)
		if methods != nil && !slices.Contains(methods, "none") {
			return p, true
		}
	}
	var zero profile.Profile
	return zero, false
}

// validateProfiles enforces the MUST clauses each enabled
// [profile.Profile] inherits from its source spec. The check runs
// after [config.applyDefaults] so default-on features are visible to
// the lookup, and after [config.validateScopes] so scope-shape errors
// surface first.
// The rule is one-directional and add-only: a profile MUST NOT be
// relaxed by a later option, but stricter-than-profile configurations
// are permitted (an embedder may layer additional [WithFeature] calls
// on top). The library therefore only fails [New] when a required
// flag is missing — never when an extra flag is present. The
// add-only invariant is the defensive twin of the auto-enable
// contract documented on [WithProfile]: WithProfile only appends to
// [config.features] and no public [Option] removes a feature, so a
// missing required feature can only originate from an internal
// refactor that violates the contract. The check here surfaces that
// regression as a configuration_error rather than letting the
// runtime emit a profile-non-conformant response.
func (c *config) validateProfiles() error {
	if err := c.validateOIDCCoreAlone(); err != nil {
		return err
	}
	enabled := make(map[feature.Flag]struct{}, len(c.features))
	for _, f := range c.features {
		enabled[f] = struct{}{}
	}
	for _, p := range c.profiles {
		if err := c.validateProfile(p, enabled); err != nil {
			return err
		}
	}
	return nil
}

// validateOIDCCoreAlone rejects [profile.OIDCCore] declared next to any
// other profile: it is the explicit absence of a mandate, so pairing it
// with one is either contradictory or void.
func (c *config) validateOIDCCoreAlone() error {
	if !slices.Contains(c.profiles, profile.OIDCCore) {
		return nil
	}
	for _, p := range c.profiles {
		if p != profile.OIDCCore {
			return newConfigurationError(withProfileName(profile.OIDCCore)+
				" cannot be combined with "+withProfileName(p)+
				"; it is the explicit absence of a profile requirement", nil)
		}
	}
	return nil
}

// validateProfile checks one [profile.Profile] against the enabled
// feature set and the rest of the config. The per-profile loop is
// extracted from [config.validateProfiles] so the outer iteration
// stays under the gocognit budget as additional MUST clauses land
// (Access Token TTL, refresh grace, client auth method, …).
func (c *config) validateProfile(p profile.Profile, enabled map[feature.Flag]struct{}) error {
	if c.issuingAlg() == AlgRS256 && profile.IsFAPI(p) {
		return newConfigurationError(withProfileName(p)+
			" does not permit WithSigningAlgorithm(RS256); FAPI 2.0 Security Profile §5.4.1 allows PS256, ES256 or EdDSA", nil)
	}
	for _, req := range profile.RequiredFeatures(p) {
		if _, ok := enabled[req]; ok {
			continue
		}
		if needsAuthorizeEndpoint(req) && !grantsRequireAuthorizeEndpoint(c.grants) {
			continue
		}
		return newConfigurationError(withProfileName(p)+
			" requires "+withFeatureName(req), nil)
	}
	for _, anyOf := range profile.RequiredAnyOf(p) {
		if anyEnabled(enabled, anyOf) {
			continue
		}
		return newConfigurationError(withProfileName(p)+
			" requires at least one of WithFeature("+
			strings.Join(featureFlagNames(anyOf), ") or WithFeature(")+")", nil)
	}
	if err := c.validateProfileGrants(p); err != nil {
		return err
	}
	return c.validateProfileTiming(p, enabled)
}

// validateProfileTiming checks the [profile.Profile] MUST clauses that
// bound a TTL or a window: the max access-token TTL, the PAR lifetime
// ceiling, the DPoP nonce-source requirement, and the refresh-grace
// option a non-rotating profile has no use for. Extracted from [config.validateProfile] so the outer
// function stays under the linter's complexity budget; the checks run
// in the same order.
func (c *config) validateProfileTiming(p profile.Profile, enabled map[feature.Flag]struct{}) error {
	if maxTTL := profile.MaxAccessTokenTTL(p); maxTTL > 0 && c.accessTokenTTL > maxTTL {
		return newConfigurationError(withProfileName(p)+
			" caps WithAccessTokenTTL at "+maxTTL.String()+
			"; got "+c.accessTokenTTL.String(), nil)
	}
	if ceiling := profile.PARLifetimeCeiling(p); ceiling > 0 && c.parLifetime >= ceiling {
		return newConfigurationError(withProfileName(p)+
			" requires WithPARTTL below "+ceiling.String()+
			"; got "+c.parLifetime.String(), nil)
	}
	if p == profile.FAPICIBA {
		if err := c.validateFAPICIBAExpiry(); err != nil {
			return err
		}
	}
	if profileForcesDPoPNonce(p) && hasDPoPFeature(enabled) && c.dpopNonces == nil {
		return newConfigurationError(withProfileName(p)+
			" requires a DPoP nonce source because DPoP is active (enabled by the profile or by WithFeature); "+
			"pass op.WithDPoPNonceSource(op.NewInMemoryDPoPNonceSource(ctx, rotate)) (single replica) or a "+
			"source shared across replicas, or choose mTLS sender-constraining instead with op.WithFeature(feature.MTLS)", nil)
	}
	// The grace window absorbs a retry of a rotation; a profile that
	// never rotates leaves the option nothing to configure.
	if profile.ForbidsRefreshTokenRotation(p) && c.refreshGracePeriodSet {
		return newConfigurationError(withProfileName(p)+
			" does not rotate refresh tokens, so WithRefreshGracePeriod has no window to set; remove the option", nil)
	}
	return nil
}

// validateFAPICIBAExpiry rejects a configured CIBA default or maximum
// above the FAPI-CIBA cap. /bc-authorize enforces the cap only on a
// client-supplied requested_expiry; the default path issues whatever
// the configuration resolves to.
func (c *config) validateFAPICIBAExpiry() error {
	limit := cibaendpoint.FAPICIBAMaxExpiry
	for _, v := range []struct {
		option string
		value  time.Duration
	}{
		{"CIBAGrant.DefaultRequestTTL", c.cibaDefaultExpiresIn},
		{"CIBAGrant.MaxRequestTTL", c.cibaMaxExpiresIn},
	} {
		if v.value > limit {
			return newConfigurationError(withProfileName(profile.FAPICIBA)+
				" caps "+v.option+" at "+limit.String()+
				"; got "+v.value.String(), nil)
		}
	}
	return nil
}

// validateProfileGrants rejects a profile whose [profile.RequiredGrants]
// set is not covered by the resolved grant set. The check runs after
// [config.applyDefaults], so the implicit authorization_code +
// refresh_token pair is visible here.
//
// Unlike the feature constraints above, a missing grant is never
// filled in for the embedder. Activating a grant pulls in
// collaborators only the deployment can provide — the CIBA grant
// needs a [store.CIBARequestStore] substore and a [HintResolver] —
// so auto-enabling would swap a precise "the profile you declared
// needs this grant" message for a substore complaint about a grant
// nobody requested. The error therefore names the option that
// activates the grant rather than silently activating it.
func (c *config) validateProfileGrants(p profile.Profile) error {
	for _, want := range profile.RequiredGrants(p) {
		if slices.Contains(c.grants, want) {
			continue
		}
		return newConfigurationError(withProfileName(p)+
			" requires the "+want.String()+" grant; enable it with "+
			grantActivationOption(want), nil)
	}
	return nil
}

// grantActivationOption names the [Option] an embedder calls to
// activate g. Grants that own a dedicated option report only that
// option, never [WithGrants]: listing the grant type alone leaves the
// grant's collaborators unwired and lands the embedder on a second
// construction error instead of a working OP.
func grantActivationOption(g grant.Type) string {
	switch g {
	case grant.CIBA:
		return "WithCIBAGrant(CIBAGrant{HintResolver: ...})"
	case grant.DeviceCode:
		return "WithDeviceCodeGrant(DeviceCodeGrant{})"
	case grant.JWTBearer:
		return "WithJWTBearerGrant(...)"
	case grant.AuthorizationCode:
		return "WithGrants(..., grant.AuthorizationCode)"
	case grant.ClientCredentials:
		return "WithGrants(..., grant.ClientCredentials)"
	case grant.RefreshToken:
		return "WithGrants(..., grant.RefreshToken)"
	}
	return "WithGrants"
}

// profileForcesDPoPNonce reports whether p requires a DPoP nonce source,
// and with it the RFC 9449 §8/§9 nonce challenge, whenever DPoP is
// active. For FAPI2MessageSigning this is the library preset, not a FAPI
// 2.0 Security Profile MUST; FAPI-CIBA inherits the same posture by
// reference (FAPI-CIBA-ID1 §5). Because a FAPI 2.0 profile enables DPoP
// itself when neither feature.DPoP nor feature.MTLS is configured, an
// otherwise unconfigured Message Signing deployment needs the source.
func profileForcesDPoPNonce(p profile.Profile) bool {
	switch p {
	case profile.FAPI2MessageSigning, profile.FAPICIBA:
		return true
	case profile.OAuth21, profile.OIDCCore, profile.FAPI2Baseline:
		return false
	}
	return false
}

// hasDPoPFeature reports whether [feature.DPoP] is in have. The check
// is split out so [validateProfile] reads as a guarded clause rather
// than poking the map directly.
func hasDPoPFeature(have map[feature.Flag]struct{}) bool {
	_, ok := have[feature.DPoP]
	return ok
}

// anyEnabled reports whether any flag in want is present in have. The
// helper exists so [config.validateProfiles] reads as the disjunctive
// rule from the spec rather than an inlined map lookup loop.
func anyEnabled(have map[feature.Flag]struct{}, want []feature.Flag) bool {
	for _, f := range want {
		if _, ok := have[f]; ok {
			return true
		}
	}
	return false
}

// featureFlagNames returns the [featureOptionName] of every flag in fs
// in the same order, suitable for joining into a human-readable error
// message. Centralising the conversion keeps the formatting consistent
// across [config.validateProfiles] and any future profile-aware
// diagnostics.
func featureFlagNames(fs []feature.Flag) []string {
	names := make([]string, len(fs))
	for i, f := range fs {
		names[i] = featureOptionName(f)
	}
	return names
}

// withFeatureName renders "WithFeature(feature.X)" for error text.
func withFeatureName(f feature.Flag) string {
	return "WithFeature(" + featureOptionName(f) + ")"
}

// featureOptionName returns the exported identifier an embedder passes
// to [WithFeature] ("feature.DPoP"), for error text, as
// [profileOptionName] does for profiles. Wire output keeps
// [feature.Flag.String].
func featureOptionName(f feature.Flag) string {
	switch f {
	case feature.PKCE:
		return "feature.PKCE"
	case feature.PAR:
		return "feature.PAR"
	case feature.JAR:
		return "feature.JAR"
	case feature.JARM:
		return "feature.JARM"
	case feature.DPoP:
		return "feature.DPoP"
	case feature.MTLS:
		return "feature.MTLS"
	case feature.Introspect:
		return "feature.Introspect"
	case feature.Revoke:
		return "feature.Revoke"
	}
	return "feature.Flag(" + strconv.Itoa(int(f)) + ")"
}
