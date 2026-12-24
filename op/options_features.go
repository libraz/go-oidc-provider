package op

import (
	"errors"
	"time"

	"github.com/libraz/go-oidc-provider/internal/resourceindicator"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
)

// WithFeature enables an optional protocol extension. The option may be
// repeated; each call adds to the enabled set.
// Idempotent: enabling a flag that is already present is a silent
// no-op rather than a configuration error. This matches the
// auto-enable contract [WithProfile] introduced so an embedder may write
// `WithProfile(FAPI2Baseline)` plus `WithFeature(feature.PAR)` —
// either order, before or after — without the second call failing
// because the profile already activated the flag.
//
// [feature.PAR] and [feature.JARM] serve the authorization endpoint only. Set
// here without the authorization_code grant, they make [New] fail with
// [ErrAuthorizationCodeGrantRequired]; a profile that implies them leaves
// them off instead. [feature.JAR] is accepted without that grant, and has no
// effect unless CIBA is enabled.
// Stable since v1.0.
func WithFeature(f feature.Flag) Option {
	return optionFunc(func(c *config) error {
		if !f.IsValid() {
			return newConfigurationError("WithFeature received an unknown feature flag", nil)
		}
		if needsAuthorizeEndpoint(f) {
			c.recordNeedsAuthorizationCode(withFeatureName(f))
		}
		if featureEnabled(c.features, f) {
			return nil
		}
		c.features = append(c.features, f)
		return nil
	})
}

// needsAuthorizeEndpoint reports whether f only changes requests to, or
// responses from, the authorization endpoint. [feature.JAR] is not one:
// CIBA takes signed requests too.
func needsAuthorizeEndpoint(f feature.Flag) bool {
	return f == feature.PAR || f == feature.JARM
}

// MaxAccessTokenTTL is the implementation-defined upper bound the
// option layer enforces on [WithAccessTokenTTL]. The value (24 hours)
// is intentionally generous — long enough that an embedder running an
// internal API behind the OP can pick a TTL that aligns with their
// session lifetime — while still rejecting the obviously-wrong inputs
// (multi-day or multi-year) that produce tokens whose practical
// invalidation requires the per-grant revocation pathway. The bound
// composes with profile-supplied caps: a configured FAPI profile pulls
// the bound down to its 10-minute limit ([profile.MaxAccessTokenTTL]),
// and the more-restrictive value wins.
//
// The canonical value lives in [timex.AccessTokenTTLMax]; this name is
// preserved for embedders that already reference the constant.
const MaxAccessTokenTTL = timex.AccessTokenTTLMax

// WithAccessTokenTTL overrides the lifetime applied to issued access
// tokens. Zero means "use [DefaultAccessTokenTTL]"; a negative or sub-second value
// is rejected at the option site so the misconfiguration surfaces at
// startup rather than silently expiring tokens at the wrong cadence.
// Values above [MaxAccessTokenTTL] are also rejected so a typo cannot
// produce a token whose practical invalidation requires per-grant
// revocation; when [WithProfile] is also configured, the embedder's
// TTL MUST stay at or below the profile's bound (see
// [profile.MaxAccessTokenTTL] — FAPI 2.0 §3.1.9 caps at 10 minutes).
// Stricter-than-profile values are accepted; a value above the bound
// fails [New].
// Stable since v1.0.
func WithAccessTokenTTL(ttl time.Duration) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithAccessTokenTTL"); err != nil {
			return err
		}
		if err := checkWireSeconds("WithAccessTokenTTL", ttl); err != nil {
			return err
		}
		if ttl > MaxAccessTokenTTL {
			return newConfigurationError("WithAccessTokenTTL exceeds implementation-defined maximum (24h)", nil)
		}
		c.accessTokenTTL = ttl
		return nil
	})
}

// WithRefreshTokenTTL overrides the lifetime applied to issued refresh
// tokens. Zero means "use [DefaultRefreshTokenTTL]" (30 days); a
// negative or sub-second value is rejected at the option site so the
// misconfiguration surfaces at startup rather than silently issuing
// tokens with the wrong cadence.
//
// Refresh tokens are issued only when the granted scope contains
// "openid" AND the client's GrantTypes includes "refresh_token"; the
// library defaults to the lax reading of OIDC Core 1.0 §11 in which
// the "offline_access" scope governs consent UX and the TTL bucket
// (see [WithRefreshTokenOfflineTTL]) but does not gate issuance.
// Embedders who want the strict §11 reading — refresh issued only
// when "offline_access" is granted — pass [WithStrictOfflineAccess].
// To disable refresh tokens entirely, remove "refresh_token" from
// the per-client GrantTypes or from the global [WithGrants] set;
// without that grant [New] refuses this option.
// Stable since v1.0.
func WithRefreshTokenTTL(ttl time.Duration) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithRefreshTokenTTL"); err != nil {
			return err
		}
		if err := checkWireSeconds("WithRefreshTokenTTL", ttl); err != nil {
			return err
		}
		c.refreshTokenTTL = ttl
		c.recordNeedsRefreshToken("WithRefreshTokenTTL")
		return nil
	})
}

// WithRefreshTokenOfflineTTL overrides the lifetime applied to
// refresh tokens issued under the OIDC Core 1.0 §11 "offline_access"
// scope. The default zero value defers to [WithRefreshTokenTTL] so
// embedders that do not distinguish offline use see no behaviour
// change. When set to a non-zero value, refresh tokens issued
// alongside an `offline_access`-bearing grant get the offline TTL
// while conventional online refresh continues to use the refresh-
// token TTL.
//
// The split makes the discovery-advertised "offline_access" scope
// operationally observable: under the lax reading it lengthens the
// refresh-token lifetime; under [WithStrictOfflineAccess] it is the
// only path that issues a refresh token at all. Without the
// refresh_token grant [New] refuses this option.
// Stable since v1.0.
func WithRefreshTokenOfflineTTL(ttl time.Duration) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithRefreshTokenOfflineTTL"); err != nil {
			return err
		}
		if err := checkWireSeconds("WithRefreshTokenOfflineTTL", ttl); err != nil {
			return err
		}
		c.refreshTokenOfflineTTL = ttl
		c.recordNeedsRefreshToken("WithRefreshTokenOfflineTTL")
		return nil
	})
}

// WithPARTTL overrides the lifetime of a request_uri issued by the
// PAR endpoint (RFC 9126 §2.2). Zero means "use the library default"
// (60 seconds). A negative or sub-second value is rejected at the option site so the
// misconfiguration surfaces at startup.
//
// The lifetime bounds only how long the client has to present the
// request_uri at /authorize: the expiry is checked when the request_uri
// is resolved there, not when the authorization code is later emitted.
// An interactive login (password + second factor + consent) that runs
// longer than the lifetime therefore still completes — the request_uri
// is single-use, and single-use, not expiry, is what the store enforces
// at code emission. Deployments whose clients push a request_uri and
// only redirect the browser some time later can raise this to widen the
// presentation window; RFC 9126 §2.2 suggests a short value (typically
// 60 seconds). Under a FAPI profile the lifetime must stay below
// [profile.PARLifetimeCeiling] (600 seconds); [New] rejects a longer one.
//
// Without the authorization_code grant [New] fails with
// [ErrAuthorizationCodeGrantRequired], and without PAR with a configuration
// error.
//
// Stable since v1.5.
func WithPARTTL(ttl time.Duration) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithPARTTL"); err != nil {
			return err
		}
		if err := checkWireSeconds("WithPARTTL", ttl); err != nil {
			return err
		}
		c.parLifetime = ttl
		c.recordNeedsAuthorizationCode("WithPARTTL")
		c.parTTLExplicit = c.parTTLExplicit || !c.applyingDefaults
		return nil
	})
}

// WithStrictOfflineAccess flips the refresh-token issuance gate to
// the strict reading of OIDC Core 1.0 §11: refresh tokens are issued
// only when the granted scope contains "offline_access" (in addition
// to the existing "openid" + per-client `refresh_token` grant
// requirement). Authorization-code exchanges that satisfy the other
// conditions but lack `offline_access` succeed with an `access_token`
// + `id_token` and no `refresh_token` field — mirroring today's
// "client lacks refresh_token grant" path.
//
// At /token (grant_type=refresh_token), a refresh request whose
// originating grant did not carry `offline_access` fails with
// `invalid_grant` ("refresh disabled by current policy"). The check
// runs before the refresh token is consumed, so a refused pre-flag
// token is left unconsumed: it stays refused while the flag is on and
// becomes redeemable again if the flag is lifted. A token presented
// again inside its rotation grace window, already consumed by the
// first use, is held to the same check after the exchange. While the
// flag is on, introspection reports a token it refuses as inactive.
//
// The flag is incompatible with [WithOpenIDScopeOptional]: §11 has
// no meaning for non-OIDC requests, so combining the two would
// silently disable every refresh issuance. [op.New] returns
// `op.Error{Code: codeConfiguration}` on the conflict.
//
// Without the refresh_token grant [New] refuses the option.
//
// Default false. The lax reading — a refresh token issued whenever the
// `refresh_token` grant is registered and the scope contains "openid" —
// is what this library has always done, and it is the majority posture
// among deployed providers. The strict reading is the minority one, and
// a relying party written against a provider that takes it will not
// notice the difference until it asks for offline access and gets a
// refresh token it did not request.
// Stable since v1.0.
func WithStrictOfflineAccess() Option {
	return optionFunc(func(c *config) error {
		c.strictOfflineAccess = true
		c.recordNeedsRefreshToken("WithStrictOfflineAccess")
		return nil
	})
}

// WithAccessTokenFormat selects the global access-token format.
// Default [AccessTokenFormatJWT]; passing [AccessTokenFormatOpaque]
// switches the access tokens the OP mints for the grants it implements
// itself — authorization_code, refresh_token, client_credentials,
// device_code, CIBA — onto the opaque-bearer path described in
// [store.OpaqueAccessToken].
//
// Two issuance paths stay outside the option's reach:
//
//   - [BoundAccessToken] always mints an RFC 9068 JWT. A bound token
//     carries the handler's own claims and an audience set, and the
//     opaque shadow row has room for neither, so an opaque deployment
//     would hand the resource server a token stripped of the claims
//     the handler issued it for.
//   - A [CustomGrantResponse.AccessToken] is whatever the handler
//     signed or minted; the OP writes the value verbatim and has no
//     say in its shape.
//
// A refresh chain rooted in a custom grant does converge on the
// configured format: the rotated access token is minted by the OP
// through the ordinary path, so a chain whose root was a bound JWT
// yields opaque successors under an opaque deployment.
//
// When the opaque format is selected the configured [Store] MUST
// return a non-nil [store.OpaqueAccessTokenStore] from
// [store.Store.OpaqueAccessTokens]; [New] rejects the configuration
// at construction time when the substore is nil so a misconfiguration
// surfaces at startup rather than the first /token request.
//
// If [WithAccessTokenFormatPerAudience] is also set, this option
// supplies the fallback for any RFC 8707 resource indicator absent
// from the map.
//
// Stable since v1.0.
func WithAccessTokenFormat(f store.AccessTokenFormat) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithAccessTokenFormat"); err != nil {
			return err
		}
		if !f.IsValid() {
			return newConfigurationError("WithAccessTokenFormat received an unknown AccessTokenFormat value", nil)
		}
		c.accessTokenFormat = f
		return nil
	})
}

// WithAccessTokenFormatPerAudience binds an access-token format to
// each RFC 8707 resource indicator. Tokens minted for a request whose
// resource value matches a key in the map use the mapped format;
// tokens for any other resource (including the empty default
// audience) fall back to [WithAccessTokenFormat] or, if that option
// is also absent, [AccessTokenFormatJWT].
//
// Map keys MUST be valid resource indicators per RFC 8707 §2 and
// RFC 3986 §6:
//   - absolute URI with a non-empty scheme and host;
//   - no fragment;
//   - no userinfo;
//   - empty-string keys are rejected — the global default belongs in
//     [WithAccessTokenFormat].
//
// Each key is canonicalised at construction time (scheme + host
// lowercased, default port stripped, trailing slash normalised) and
// stored in canonical form. The token endpoint canonicalises the
// request's resource parameter through the same helper before the map
// lookup, so a wire-form value that differs from the registered key
// only by case or trailing slash still selects the correct format.
//
// Non-canonical keys that the helper cannot resolve to an absolute
// URI fail at [New] so an embedder cannot ship a typo that silently
// disables the policy. Map values MUST be one of the documented
// constants ([AccessTokenFormatJWT] or [AccessTokenFormatOpaque]);
// unknown values are rejected with the same "fail-fast at
// construction" posture as [WithAccessTokenFormat].
//
// When the map contains any [AccessTokenFormatOpaque] value the
// configured [Store] MUST return a non-nil
// [store.OpaqueAccessTokenStore]; the construction-time validator
// enforces the same rule that [WithAccessTokenFormat] applies.
//
// Pass every audience in a single call; a second call makes [New] fail.
// The supplied map is defensive-copied so a later mutation of the
// caller's map cannot silently change the OP's policy at runtime.
//
// Stable since v1.0.
func WithAccessTokenFormatPerAudience(m map[string]store.AccessTokenFormat) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithAccessTokenFormatPerAudience"); err != nil {
			return err
		}
		if len(m) == 0 {
			return newConfigurationError("WithAccessTokenFormatPerAudience requires at least one entry", nil)
		}
		out := make(map[string]store.AccessTokenFormat, len(m))
		for raw, f := range m {
			canonical, err := canonicalAudienceEntry(raw, f, out)
			if err != nil {
				return err
			}
			out[canonical] = f
		}
		c.accessTokenFormatPerAudience = out
		return nil
	})
}

// canonicalAudienceEntry validates one (raw, format) pair from
// [WithAccessTokenFormatPerAudience] and returns the canonical key.
// Splitting this out keeps the option's cognitive complexity below the
// linter's gocognit ceiling.
func canonicalAudienceEntry(raw string, f store.AccessTokenFormat, out map[string]store.AccessTokenFormat) (string, error) {
	if raw == "" {
		return "", newConfigurationError("WithAccessTokenFormatPerAudience: empty key is "+
			"reserved; use WithAccessTokenFormat for the default audience", nil)
	}
	if !f.IsValid() {
		return "", newConfigurationError("WithAccessTokenFormatPerAudience["+raw+
			"]: unknown AccessTokenFormat value", nil)
	}
	canonical, err := canonicalAudienceKey(raw)
	if err != nil {
		return "", err
	}
	if _, dup := out[canonical]; dup {
		return "", newConfigurationError("WithAccessTokenFormatPerAudience: "+
			"two keys canonicalise to the same value ("+canonical+")", nil)
	}
	return canonical, nil
}

// canonicalAudienceKey runs the supplied raw audience identifier
// through [resourceindicator.Canonicalize] and translates the typed
// validation error onto a [Error] suitable for [New] to return. The
// helper exists so the map-build loop above stays at one screen and
// so a future per-audience knob (TTL, format hints, …) reuses the
// same canonicalisation invariants.
func canonicalAudienceKey(raw string) (string, error) {
	canonical, err := resourceindicator.Canonicalize(raw)
	if err == nil {
		return canonical, nil
	}
	desc := "WithAccessTokenFormatPerAudience[" + raw + "]: "
	switch {
	case errors.Is(err, resourceindicator.ErrFragment):
		desc += "fragment is not permitted"
	case errors.Is(err, resourceindicator.ErrUserinfo):
		desc += "userinfo is not permitted"
	case errors.Is(err, resourceindicator.ErrNotAbsolute):
		desc += "must be an absolute URI with scheme and host"
	case errors.Is(err, resourceindicator.ErrParse):
		desc += "not a valid URI"
	default:
		desc += err.Error()
	}
	return "", newConfigurationError(desc, err)
}
