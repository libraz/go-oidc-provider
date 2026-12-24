package op

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/libraz/go-oidc-provider/internal/discovery"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/identifier"
	"github.com/libraz/go-oidc-provider/internal/nilcheck"
	"github.com/libraz/go-oidc-provider/op/profile"
)

// WithClaimsSupported populates the discovery document's
// claims_supported field with the supplied claim names. OIDC Discovery
// 1.0 §3 lists claims_supported as RECOMMENDED — clients consult it to
// decide whether a particular claim is worth requesting via scope or
// via the §5.5 "claims" parameter — but the spec leaves the OP free to
// omit the field when the OP cannot pre-enumerate its claim universe.
//
// The library default is to omit the field. The library's claims
// projector emits OIDC Core 1.0 §5.4 standard claims when the
// configured [op/store.UserStore] returns matching values, and the
// list of which standard claims a particular embedder actually
// surfaces depends entirely on what the user store fills in; rather
// than guess, the library leaves the discovery field blank by default
// so embedders cannot accidentally advertise claims they never emit.
//
// Callers supply the closed list themselves. A typical FAPI 2.0
// deployment that exposes profile / email / phone scopes would call:
//
//	op.WithClaimsSupported(
//	    "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce",
//	    "name", "given_name", "family_name", "preferred_username",
//	    "email", "email_verified",
//	)
//
// The supplied slice is copied defensively. Passing the option twice
// fails at construction time so the operator notices the duplicate.
// Passing a nil or empty slice records the empty list (the discovery
// document still omits the field — the omitempty JSON tag covers
// both cases) so the option doubles as an "explicitly no claims"
// declaration when an embedder needs that posture. A name that is empty, or
// that no request can carry (a NUL byte, invalid UTF-8), is rejected.
//
// Stable since v1.0.
func WithClaimsSupported(claims ...string) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithClaimsSupported"); err != nil {
			return err
		}
		for i, name := range claims {
			if name == "" || !identifier.Text(name) {
				return newConfigurationError("WithClaimsSupported["+strconv.Itoa(i)+"]: "+strconv.Quote(name)+
					" must be a non-empty claim name in valid UTF-8 without a NUL byte", nil)
			}
		}
		c.claimsSupported = slices.Clone(claims)
		if c.claimsSupported == nil {
			// slices.Clone(nil) returns nil; record an empty slice so
			// the "option was supplied" signal is preserved without
			// changing the wire output (claims_supported uses
			// omitempty).
			c.claimsSupported = []string{}
		}
		return nil
	})
}

// WithACRValuesSupported populates the discovery document's
// acr_values_supported field with the supplied Authentication Context
// Class Reference values. OIDC Discovery 1.0 §3 lists the field as
// OPTIONAL — clients consult it to discover which acr_values the OP
// recognises so they can request a specific authentication strength
// up front instead of negotiating it after a failed flow.
//
// The values come from the OP's local trust framework or federation
// profile: RFC 8176 authentication-method references
// (e.g. "urn:mace:incommon:iap:silver"), NIST SP 800-63 step-up
// labels, or custom URNs the deployment has standardised on. The
// library does NOT aggregate the values from per-client
// default_acr_values metadata because a registry of N clients would
// grow the discovery document without bound; the embedder publishes
// the closed list it actually supports instead.
//
// The supplied slice is copied defensively so a later mutation of the
// caller's slice cannot silently change the wire output. Passing the
// option with no arguments records "no values supported" — the
// discovery document still omits the field via the omitempty JSON
// tag, but the option-was-set signal is preserved. Each value MUST be
// non-empty; an empty-string entry is rejected at construction time
// because OIDC Discovery 1.0 §3 leaves the value format open but an
// empty class reference cannot be matched against a request. A value
// with white space, a control character or invalid UTF-8 is rejected too:
// the acr_values parameter separates its values by white space, so no
// client could request it there. [New] rejects a value over 255
// characters: it could be advertised but never recorded.
//
// Stable since v1.0.
func WithACRValuesSupported(values ...string) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithACRValuesSupported"); err != nil {
			return err
		}
		for i, v := range values {
			if v == "" {
				return newConfigurationError("WithACRValuesSupported received an empty value at index "+strconv.Itoa(i), nil)
			}
			if strings.ContainsFunc(v, unicode.IsSpace) || !httpx.WellFormedParameter("acr_values", v) {
				return newConfigurationError("WithACRValuesSupported["+strconv.Itoa(i)+"]: "+strconv.Quote(v)+
					" must be valid UTF-8 without white space and control characters; acr_values separates its values by white space", nil)
			}
		}
		c.acrValuesSupported = slices.Clone(values)
		if c.acrValuesSupported == nil {
			// slices.Clone(nil) returns nil; record an empty slice so
			// the "option was supplied" signal is preserved without
			// changing the wire output (acr_values_supported uses
			// omitempty).
			c.acrValuesSupported = []string{}
		}
		return nil
	})
}

// WithClaimsParameterDisabled turns off the OP's handling of the OIDC
// Core 1.0 §5.5 "claims" request parameter. The library default is
// on: the parser is always wired; the discovery document advertises
// claims_parameter_supported: true; the authorize / par endpoints
// honour any incoming payload by persisting it on the originating
// grant; the userinfo and id_token issuance paths project the
// requested claims when the user store has matching values. A claim is
// released only with the user's consent: through an approved scope that
// carries it, or approved by name on the consent page. A claim that only
// scopes the client may not request carry is left out.
// This option flips the discovery advertisement off, makes the authorize /
// par parsers silently drop the parameter (no invalid_request), and
// disables the userinfo / id_token projection.
//
// The projection is gated on the grant being read, not on the request
// being parsed, so turning the parameter off also silences grants that
// were established while it was still on — including the ones reached
// through refresh rotation, which would otherwise keep releasing the
// requested claims for the life of the refresh chain. Claims the
// granted scopes release are unaffected. The persisted payload itself
// is left on the grant as the record of what the user consented to, so
// turning the parameter back on restores the projection.
//
// The switch is provided so an embedder that does not want to expose
// per-claim consent (e.g. a deployment whose RPs already negotiate
// claims out-of-band) can run scope-driven release only. It does not affect the parser's malformed-
// JSON rejection: a payload that is genuinely malformed is still
// rejected at the wire boundary irrespective of the switch, because
// the parser also services the FAPI 2.0 conformance flow which
// expects a uniform invalid_request shape.
//
// Stable since v1.5.
func WithClaimsParameterDisabled() Option {
	return optionFunc(func(c *config) error {
		c.claimsParameterDisabled = true
		return nil
	})
}

// DiscoveryMetadata carries the static RFC 8414 §2 metadata fields an
// embedder injects into the OP's discovery document. The fields are
// values the OP itself does not own — the human-readable URLs and the
// list of UI locales the deployment supports — so they MUST be
// supplied by the embedder rather than guessed by the library.
//
// The four named fields map 1:1 to discovery JSON keys; Extra accepts
// arbitrary additional keys (RFC 8414 §2 explicitly permits unknown
// metadata members). Keys that collide with an OP-controlled field
// name (issuer, authorization_endpoint, response_types_supported, …)
// are rejected at op.New construction time so embedders cannot silently
// shadow protocol-defining values.
type DiscoveryMetadata struct {
	// ServiceDocumentation is the URL of the OP's developer
	// documentation (RFC 8414 §2 "service_documentation"). The empty
	// string omits the field from the wire.
	ServiceDocumentation string

	// OPPolicyURI is the URL of the OP's privacy policy
	// (OpenID Connect Discovery 1.0 §3 / RFC 8414 §2
	// "op_policy_uri"). The empty string omits the field.
	OPPolicyURI string

	// OPTermsOfServiceURI is the URL of the OP's terms-of-service
	// page (OpenID Connect Discovery 1.0 §3 / RFC 8414 §2
	// "op_tos_uri"). The empty string omits the field.
	OPTermsOfServiceURI string

	// UILocalesSupported lists the BCP 47 language tags the OP's
	// human-facing UI supports (OpenID Connect Discovery 1.0 §3 /
	// RFC 8414 §2 "ui_locales_supported"). Nil and empty are
	// equivalent — when omitted, the discovery builder falls back to
	// every locale registered with the runtime resolver (seed
	// bundles plus [WithLocaleBundle] additions). An explicit non-empty
	// list overrides the auto-derivation, so embedders that ship a
	// bundle for internal use without exposing it to RPs can keep the
	// shorter wire-form.
	UILocalesSupported []string

	// MTLSEndpointAliases publishes alternative URLs at which the OP
	// serves its mTLS-required endpoints (RFC 8705 §5). Keys MUST
	// match discovery endpoint metadata names exactly as they appear
	// on the wire (e.g. "token_endpoint", "introspection_endpoint",
	// "revocation_endpoint", "userinfo_endpoint",
	// "registration_endpoint",
	// "device_authorization_endpoint",
	// "pushed_authorization_request_endpoint", or
	// "backchannel_authentication_endpoint"); values are absolute
	// URLs that require client-certificate authentication.
	//
	// The field is structurally feature-gated: it is published only
	// when [feature.MTLS] is enabled. Each alias must also name an
	// endpoint that is enabled and mounted; op.New rejects an alias
	// targeting a disabled or absent endpoint.
	//
	// A published alias names its endpoint as the main URL does: a DPoP
	// proof may carry it as "htu", and an assertion may carry it as "aud"
	// wherever the main URL is accepted there.
	//
	// Deployments that front a single hostname (the canonical
	// *_endpoint values are already mTLS-capable) leave this map nil
	// or empty so the field stays absent from the discovery
	// document — RFC 8705 §5 makes the publication MAY, not MUST.
	//
	// Spec: RFC 8705 §5.
	MTLSEndpointAliases map[string]string

	// Extra carries arbitrary embedder-defined passthrough keys. The
	// values are JSON-marshalled into the discovery document at the
	// top level. Keys MUST be valid RFC 8414 metadata names (lowercase
	// snake_case is conventional but the library does not enforce a
	// shape) and MUST NOT collide with any OP-controlled field name;
	// op.New rejects collisions at construction time so a typo cannot
	// silently shadow a protocol-defining value.
	Extra map[string]any
}

// WithDiscoveryMetadata injects static RFC 8414 §2 metadata fields into
// the OP's discovery document. The OP does not own the URLs or the
// list of UI locales the deployment supports; the embedder supplies
// them through this option, and the library merges them into the
// document at construction time.
//
// The four named [DiscoveryMetadata] fields are typed for safety;
// arbitrary additional metadata keys go into [DiscoveryMetadata.Extra]
// and are passed through verbatim. RFC 8414 §2 explicitly permits
// unknown metadata members, so embedders that publish a custom field
// (e.g. an organisation-specific extension) can do so without the
// library knowing about it.
//
// The option enforces an override-deny invariant: any [Extra] key that
// matches an OP-controlled field name (issuer, authorization_endpoint,
// response_types_supported, jwks_uri, …) is rejected at op.New, and
// the error names the offending key. The deny-list is computed via
// reflection over the discovery document shape, so it stays in sync
// with the library's wire output as new fields land.
//
// The option may be supplied at most once; a duplicate call returns
// a configuration error so an embedder notices the conflict.
//
// Each URL, and each [DiscoveryMetadata.MTLSEndpointAliases] value, must be an
// absolute https URL, or http on a loopback host, without userinfo or fragment,
// that a URI can carry as written: percent-encode other characters and write
// an international host name in its xn-- form.
//
// Spec: RFC 8414 §2.
//
// Stable since v1.0.
func WithDiscoveryMetadata(meta DiscoveryMetadata) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithDiscoveryMetadata"); err != nil {
			return err
		}
		if err := validateDiscoveryMetadataExtra(meta.Extra); err != nil {
			return err
		}
		if err := validateDiscoveryMetadataURLs(meta); err != nil {
			return err
		}
		c.discoveryMetadata = cloneDiscoveryMetadata(meta)
		return nil
	})
}

func validateDiscoveryMetadataURLs(meta DiscoveryMetadata) error {
	rules := publishedURLRules{loopbackHTTP: true}
	for field, raw := range map[string]string{
		"service_documentation": meta.ServiceDocumentation,
		"op_policy_uri":         meta.OPPolicyURI,
		"op_tos_uri":            meta.OPTermsOfServiceURI,
	} {
		if raw == "" {
			continue
		}
		if problem := publishedURLProblem(raw, rules); problem != "" {
			return newConfigurationError("WithDiscoveryMetadata: "+field+" "+problem, nil)
		}
	}
	for key, raw := range meta.MTLSEndpointAliases {
		if key == "" {
			return newConfigurationError("WithDiscoveryMetadata: mtls_endpoint_aliases contains an empty key", nil)
		}
		if !isDocumentedMTLSEndpointAlias(key) {
			return newConfigurationError("WithDiscoveryMetadata: mtls_endpoint_aliases contains unsupported endpoint key "+key, nil)
		}
		if problem := publishedURLProblem(raw, rules); problem != "" {
			return newConfigurationError("WithDiscoveryMetadata: mtls_endpoint_aliases["+key+"] "+problem, nil)
		}
	}
	return nil
}

func isDocumentedMTLSEndpointAlias(key string) bool {
	switch key {
	case "token_endpoint", "introspection_endpoint", "revocation_endpoint", "userinfo_endpoint",
		"registration_endpoint", "device_authorization_endpoint", "pushed_authorization_request_endpoint",
		"backchannel_authentication_endpoint":
		return true
	default:
		return false
	}
}

// validateDiscoveryMetadataExtra rejects empty Extra keys and any key
// that collides with an OP-controlled discovery field. The four named
// fields appearing under Extra are blocked because they already have
// typed slots on [DiscoveryMetadata]; a duplicate would create two
// sources of truth.
func validateDiscoveryMetadataExtra(extra map[string]any) error {
	if len(extra) == 0 {
		return nil
	}
	denied := opControlledKeySet()
	for key := range extra {
		if key == "" {
			return newConfigurationError("WithDiscoveryMetadata: Extra contains an empty key", nil)
		}
		if _, blocked := denied[key]; blocked {
			return newConfigurationError("WithDiscoveryMetadata: Extra key "+key+" collides with an OP-controlled discovery field", nil)
		}
	}
	return nil
}

// cloneDiscoveryMetadata copies meta into a fresh [DiscoveryMetadata]
// so the option does not retain a reference to the embedder's slices /
// maps. The maps are cloned only when populated to keep the wire shape
// (omitempty) stable across nil and empty inputs.
func cloneDiscoveryMetadata(meta DiscoveryMetadata) DiscoveryMetadata {
	out := DiscoveryMetadata{
		ServiceDocumentation: meta.ServiceDocumentation,
		OPPolicyURI:          meta.OPPolicyURI,
		OPTermsOfServiceURI:  meta.OPTermsOfServiceURI,
		UILocalesSupported:   slices.Clone(meta.UILocalesSupported),
	}
	if len(meta.MTLSEndpointAliases) > 0 {
		out.MTLSEndpointAliases = maps.Clone(meta.MTLSEndpointAliases)
	}
	if len(meta.Extra) > 0 {
		out.Extra = maps.Clone(meta.Extra)
	}
	return out
}

// opControlledKeySet returns the set of discovery JSON keys the OP
// itself populates. The set is recomputed on every call from
// [discovery.OPControlledFieldNames]; the override-deny check runs only
// at op.New construction time, so the per-call cost is negligible and
// a package-level cache is unnecessary.
func opControlledKeySet() map[string]struct{} {
	names := discovery.OPControlledFieldNames()
	out := make(map[string]struct{}, len(names))
	for _, n := range names {
		out[n] = struct{}{}
	}
	return out
}

// WithOpenIDScopeOptional lifts the OpenID Connect Core 1.0 §3.1.2.1
// requirement that every authorization request include the "openid"
// scope. With the option set, the OP serves both flavours from the
// same /authorize endpoint: requests carrying "openid" run the OIDC
// path (id_token + userinfo); requests omitting "openid" run as plain
// OAuth 2.0 authorization_code (access token + optional refresh token,
// no id_token). The token endpoint's id_token issuance stays
// scope-driven, so a downgrade to OAuth 2.0 never produces a stray
// id_token.
//
// Use this only when the deployment intentionally serves non-OIDC
// clients. The default posture (option absent) matches OIDC: a request
// missing "openid" is rejected before the redirect with
// invalid_scope. Discovery and userinfo are unchanged — the OP
// remains a fully-capable OIDC OP and clients that want id_tokens
// only need to keep "openid" in their scope list.
//
// The flag is incompatible with [profile.Profile] sets that mandate
// OIDC semantics (FAPI 2.0 Baseline / Message Signing); op.New
// rejects the combination at construction time.
//
// Stable since v1.0.
func WithOpenIDScopeOptional() Option {
	return optionFunc(func(c *config) error {
		c.openIDScopeOptional = true
		return nil
	})
}

// WithACRPolicy installs a custom [ACRPolicy] that decides what acr /
// amr claims the OP writes onto issued id_tokens and which acr_values
// requests the OP treats as satisfied. The library default is
// [DefaultACRPolicy], which satisfies only the canonical AAL URIs at
// or below the level the login reached. Pass an [ACRLevels] to give
// deployment-specific acr values a level, or supply an own
// implementation for any other mapping. Passing nil restores the
// library default.
//
// Only sign-ins at the authorization endpoint ask the policy. A token of the
// device-code or CIBA grant carries the acr recorded at the approval. The option
// is accepted without the authorization_code grant because [New] checks the
// values of [WithACRValuesSupported], which CIBA uses too, against the policy.
//
// Stable since v1.0.
func WithACRPolicy(p ACRPolicy) Option {
	return optionFunc(func(c *config) error {
		if err := c.claimOnce("WithACRPolicy"); err != nil {
			return err
		}
		if nilcheck.IsNil(p) {
			p = nil
		}
		c.acrPolicy = p
		return nil
	})
}

// WithProfile activates an industry security profile. Profiles compose
// multiplicatively: enabling FAPI2Baseline implies its underlying features
// and policies. Repeated profiles are rejected.
//
// When WithProfile is never called the OP runs as if
// [profile.OAuth21] were declared, so PKCE is required on every
// authorization-code request. [profile.OIDCCore] opts out of that
// default (PKCE optional for confidential clients) and cannot be
// combined with any other profile; [New] rejects the combination.
//
// WithProfile auto-enables every flag returned by
// [profile.RequiredFeatures] for the supplied profile. The auto-enable is
// idempotent: a flag already present in the configured feature set is
// silently skipped (NOT rejected as a duplicate), so an embedder may
// layer [WithFeature] before or after [WithProfile] without surprise.
// The auto-enable is intentionally add-only: WithProfile never removes
// a flag the embedder already set.
//
// Disjunctive profile constraints ([profile.RequiredAnyOf]) are also
// fulfilled with a sensible default: when none of the listed flags is
// already enabled, the FIRST member of each set is auto-enabled. For
// the FAPI 2.0 family this means [WithProfile](FAPI2Baseline) alone
// activates DPoP — picked because it has no infrastructure
// prerequisite — while an embedder who wants mTLS opts in via
// [WithFeature](feature.MTLS) and the auto-enable steps aside (the
// AnyOf is already satisfied). The defaulting is order-independent:
// it runs after every option has been applied.
// Stable since v1.0.
func WithProfile(p profile.Profile) Option {
	return optionFunc(func(c *config) error {
		if !p.IsValid() {
			return newConfigurationError("WithProfile received an unknown profile", nil)
		}
		for _, existing := range c.profiles {
			if existing == p {
				return newConfigurationError("WithProfile received duplicate profile "+profileOptionName(p), nil)
			}
		}
		c.profiles = append(c.profiles, p)
		// Auto-enable every required feature idempotently: a feature the
		// embedder already enabled is skipped, so [WithFeature] may be
		// called before or after [WithProfile].
		for _, req := range profile.RequiredFeatures(p) {
			if !req.IsValid() {
				continue
			}
			if featureEnabled(c.features, req) {
				continue
			}
			c.features = append(c.features, req)
		}
		return nil
	})
}
