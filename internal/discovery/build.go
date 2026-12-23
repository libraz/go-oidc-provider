package discovery

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/libraz/go-oidc-provider/internal/dpop"
	"github.com/libraz/go-oidc-provider/internal/jose"
)

// ErrIssuerInvalid is returned by [Validate] when the issuer URL fails
// the OIDC Discovery 1.0 §3 / FAPI 2.0 §5.4 shape constraints. The
// caller wraps this into the public op.Error envelope so the op layer
// can surface a configuration error from [op.New].
var ErrIssuerInvalid = errors.New("discovery: issuer is not a valid OIDC issuer URL")

// Input is the configuration discovery needs from the [op.Provider]
// constructor in order to build the metadata document. The struct is
// internal-only; the public API is [op.WithEndpoints] and the various
// [op.WithFeature] / [op.WithGrants] options.
type Input struct {
	// Issuer is the OP's canonical issuer URL (no trailing slash).
	Issuer string

	// MountPrefix is the URL prefix under which the OP mounts its
	// endpoints (e.g. "/oidc", "/auth", "/").
	MountPrefix string

	// Endpoints carries the relative-path overrides for each endpoint.
	// Empty fields mean the spec-default path; the OP normalises that
	// before calling Build.
	Endpoints EndpointPaths

	// Features carries booleans for the optional protocol extensions.
	// Discovery emits endpoint URLs and supported-parameter flags only
	// for features that are enabled.
	Features Features

	// GrantsSupported lists the grant_type values the OP advertises.
	GrantsSupported []string

	// AuthMethodsSupported lists the token-endpoint client
	// authentication methods. Empty means the OP advertises the default
	// set (client_secret_basic, client_secret_post, private_key_jwt,
	// none). The token endpoint accepts public clients registered with
	// token_endpoint_auth_method=none; endpoint-specific mirrors filter
	// that method where it is not allowed.
	AuthMethodsSupported []string

	// DynamicRegistrationOpen reports whether RFC 7591 POST /register
	// accepts an unauthenticated request. Open registration advertises the
	// "none" method in addition to the IAT method; closed registration does
	// not claim an unauthenticated path.
	DynamicRegistrationOpen bool

	// ProfileAllowedAuthMethods, when non-empty, filters the advertised
	// token_endpoint_auth_methods_supported (and the mirrored
	// introspection / revocation lists) down to the intersection of the
	// computed list and this allow-list. The op layer populates it
	// from the active [profile.Profile] set so an OP that runs FAPI 2.0
	// advertises only the methods FAPI 2.0 §3.1.3 actually permits,
	// regardless of which features are otherwise enabled.
	ProfileAllowedAuthMethods []string

	// ClientSigningAlgs, when non-empty, is the JWS alg set the active
	// profile admits on client-signed input. It replaces the library
	// allow-list in token_endpoint_auth_signing_alg_values_supported,
	// request_object_signing_alg_values_supported and
	// backchannel_authentication_request_signing_alg_values_supported,
	// the same set the verifiers behind those surfaces enforce.
	ClientSigningAlgs []string

	// SigningAlg is the OP's single issuing JWS alg, advertised for ID
	// tokens, UserInfo, JARM and JWT introspection. Empty means "ES256".
	SigningAlg string

	// ScopesSupported lists the scope identifiers the OP advertises
	// in the discovery document. The op layer pre-filters this list
	// (built-in standard scopes plus every registered scope whose
	// Public flag is true) so the discovery builder does not need
	// any policy of its own.
	ScopesSupported []string

	// ClaimsParameterSupported reports whether the OP honours the
	// OIDC Core 1.0 §5.5 "claims" request parameter. The library
	// defaults to true; embedders that prefer to ignore the parameter
	// call op.WithClaimsParameterDisabled().
	ClaimsParameterSupported bool

	// PairwiseEnabled reports whether the OP can issue pairwise
	// subject identifiers (i.e. op.WithPairwiseSubject is configured
	// or a custom op.WithSubjectGenerator returned a pairwise mode).
	// When true the discovery document advertises "pairwise" in
	// subject_types_supported alongside "public"; when false only
	// "public" is advertised.
	PairwiseEnabled bool

	// PromptCreate reports whether the OP accepts prompt=create (i.e. a
	// registration flow is configured). When true the discovery document
	// advertises "create" in prompt_values_supported alongside the four
	// standard values; when false only the standard values are advertised.
	PromptCreate bool

	// IDJAGGrantProfile reports whether the jwt-bearer grant trusts at
	// least one issuer under the ID-JAG profile. When true the document
	// advertises the id-jag grant profile.
	IDJAGGrantProfile bool

	// IDJAGIssuance reports whether token exchange issues ID-JAGs. When
	// true the document advertises the id-jag requested token type.
	IDJAGIssuance bool

	// ClientIDMetadataDocuments reports whether the OP resolves URL
	// client_ids through client ID metadata documents. When true the
	// document advertises client_id_metadata_document_supported.
	ClientIDMetadataDocuments bool

	// ClaimsSupported carries the explicit claim-name enumeration the
	// embedder supplied through op.WithClaimsSupported. Nil leaves
	// the discovery document's claims_supported field omitted, which
	// is the library default — the standard claim universe depends
	// on the configured user store and the library does not guess on
	// the embedder's behalf. A non-nil (possibly empty) slice is
	// copied verbatim onto the wire.
	ClaimsSupported []string

	// ACRValuesSupported carries the ACR class references the OP
	// advertises in acr_values_supported. The values come from the
	// OP's local trust framework or federation profile (RFC 8176
	// authentication-method references, NIST SP 800-63 step-up
	// labels, custom URNs); the library does not aggregate them
	// from per-client default_acr_values metadata because a registry
	// of N clients would grow the discovery document without bound.
	// Nil leaves the discovery document's acr_values_supported field
	// omitted, which is the library default. A non-nil slice is
	// copied verbatim onto the wire.
	ACRValuesSupported []string

	// AuthorizationDetailsTypesSupported carries the RFC 9396 §10
	// authorization_details "type" identifiers the OP accepts. Nil
	// leaves the field omitted; a non-nil slice is copied verbatim.
	AuthorizationDetailsTypesSupported []string

	// RequirePAR reports whether every authorization request must arrive
	// through the pushed authorization request endpoint. FAPI 2.0
	// Baseline requires this; vanilla OIDC leaves it false.
	RequirePAR bool

	// RequireJARMResponseMode reports whether the authorization endpoint
	// refuses every response mode but the JARM ones, which are then the
	// only ones advertised.
	RequireJARMResponseMode bool

	// RequireSignedRequestObject reports whether an unsigned authorization
	// request is refused. It maps to require_signed_request_object.
	RequireSignedRequestObject bool

	// GrantManagementEnabled gates the OAuth 2.0 Grant Management draft
	// discovery fields. GrantManagementActions is the advertised action
	// set; GrantManagementActionRequired maps to
	// grant_management_action_required.
	GrantManagementEnabled        bool
	GrantManagementActions        []string
	GrantManagementActionRequired bool

	// EncryptionAlgsSupported lists the JWE alg values the OP
	// advertises across the *_encryption_alg_values_supported
	// fields. The op layer supplies the closed default
	// (op.SupportedEncryptionAlgs) or the embedder's narrowed
	// subset (op.WithSupportedEncryptionAlgs). An empty list
	// suppresses every *_encryption_* array: the OP negotiates no
	// JWE at all.
	EncryptionAlgsSupported []string

	// EncryptionEncsSupported mirrors EncryptionAlgsSupported for
	// the *_encryption_enc_values_supported advertisement.
	EncryptionEncsSupported []string

	// InboundEncryptionAlgsSupported lists the JWE alg values the OP
	// can actually decrypt with, i.e. EncryptionAlgsSupported
	// intersected with the key families present in the configured
	// encryption keyset. Only request_object_encryption_alg_values_supported
	// reads it: that is the one array describing ciphertext addressed
	// to the OP's own keys, so an alg no key of the right family backs
	// is one an RP cannot use. Every other *_encryption_alg_values_supported
	// array describes encryption to the relying party's key and stays
	// on the wider EncryptionAlgsSupported list.
	//
	// The op layer supplies the value; an empty list means no
	// encrypted request object can be negotiated at all.
	InboundEncryptionAlgsSupported []string

	// Metadata carries the static RFC 8414 §2 metadata fields the
	// embedder injects through op.WithDiscoveryMetadata. The op
	// layer pre-validates the struct (override-deny check on
	// Metadata.Extra) so the discovery builder copies the values
	// onto the document without further policy.
	Metadata Metadata
}

// Metadata carries the static RFC 8414 §2 metadata fields the embedder
// publishes alongside the OP-controlled discovery document. The struct
// is wire-shape-aligned: each field maps to exactly one discovery JSON
// key, plus an Extra map for embedder-defined passthrough keys. The
// override-deny enforcement against [OPControlledFieldNames] lives in
// the op layer; this struct is a pure carrier.
type Metadata struct {
	// ServiceDocumentation maps to "service_documentation".
	ServiceDocumentation string

	// OPPolicyURI maps to "op_policy_uri".
	OPPolicyURI string

	// OPTermsOfServiceURI maps to "op_tos_uri".
	OPTermsOfServiceURI string

	// UILocalesSupported maps to "ui_locales_supported". Nil and
	// empty are equivalent (the field is omitted).
	UILocalesSupported []string

	// MTLSEndpointAliases maps to "mtls_endpoint_aliases" (RFC 8705
	// §5). The keys are discovery endpoint metadata names exactly as
	// they appear on the wire (e.g. "token_endpoint",
	// "introspection_endpoint", "revocation_endpoint",
	// "userinfo_endpoint", "registration_endpoint",
	// "device_authorization_endpoint", "pushed_authorization_request_endpoint",
	// or "backchannel_authentication_endpoint");
	// the values are the alternative URLs that require client-
	// certificate authentication. Nil and empty are equivalent (the
	// field is omitted). The discovery builder ignores this map
	// entirely unless [Features.MTLS] is true so the field is
	// structurally feature-gated.
	MTLSEndpointAliases map[string]string

	// Extra carries arbitrary passthrough fields. Keys MUST NOT
	// collide with any name returned by [OPControlledFieldNames];
	// the op layer enforces this at construction time.
	Extra map[string]any
}

// EndpointPaths mirrors op.Endpoints with internal-friendly types.
type EndpointPaths struct {
	JWKS                string
	Authorize           string
	Token               string
	UserInfo            string
	EndSession          string
	Introspect          string
	Revoke              string
	PAR                 string
	Interaction         string
	Register            string
	DeviceAuthorization string
	Backchannel         string
	GrantManagement     string
}

// Features carries the enable bits for optional protocol extensions.
type Features struct {
	PAR                 bool
	JAR                 bool
	JARM                bool
	DPoP                bool
	MTLS                bool
	Introspect          bool
	Revoke              bool
	DynamicRegistration bool

	// AuthorizeEndpoint reports whether the OP mounts the browser
	// authorization endpoint, and with it the surfaces that only exist
	// behind it: RP-Initiated Logout and Back-Channel Logout. The op
	// layer wires the flag from the same predicate that decides the
	// router mount, so the advertisement cannot drift from the routing
	// table. A machine-to-machine OP (client_credentials only) leaves it
	// false and the discovery document stops claiming endpoints that
	// would answer 404.
	AuthorizeEndpoint bool

	// DeviceCodeGrant reports whether the OP is configured to accept
	// the RFC 8628 device_code grant. The discovery builder uses the
	// flag to gate emission of the device_authorization_endpoint
	// field; the op layer wires it from the resolved grants list and
	// substore presence.
	DeviceCodeGrant bool

	// CIBAGrant reports whether the OP is configured to accept the
	// CIBA Core 1.0 grant (urn:openid:params:grant-type:ciba). The
	// discovery builder uses the flag to gate emission of the
	// backchannel_authentication_endpoint /
	// backchannel_token_delivery_modes_supported /
	// backchannel_user_code_parameter_supported /
	// backchannel_authentication_request_signing_alg_values_supported
	// fields; the op layer wires it from the resolved grants list
	// and substore presence.
	CIBAGrant bool

	// EncryptionInbound reports whether the OP holds a JWE decryption
	// keyset (op.WithEncryptionKeyset). It gates the
	// request_object_encryption_* arrays and nothing else: an encrypted
	// request object is addressed to the OP's own key, so without one
	// the OP cannot accept any.
	//
	// The outbound arrays (id_token / userinfo / authorization /
	// introspection) are NOT gated on this flag. Those responses are
	// encrypted to a key from the relying party's JWKS, which the OP
	// never has to own, so an OP with no keyset of its own can still
	// serve every one of them. They are gated on
	// [Input.EncryptionAlgsSupported] / [Input.EncryptionEncsSupported]
	// being non-empty, plus their own protocol feature where one
	// applies (JARM, Introspect).
	EncryptionInbound bool
}

// ValidateMTLSEndpointAliases verifies that every documented mTLS alias names
// an endpoint enabled by the resolved discovery input. URL shape and key-name
// validation happen at the public option boundary; this check belongs beside
// the final endpoint/feature wiring because option order cannot otherwise tell
// whether a surface is mounted. The op layer should call it during
// construction and surface the returned error as a configuration error.
func ValidateMTLSEndpointAliases(meta Metadata, in Input) error {
	if len(meta.MTLSEndpointAliases) == 0 {
		return nil
	}
	if !in.Features.MTLS {
		return errors.New("discovery: mtls endpoint aliases require the MTLS feature")
	}
	for key := range meta.MTLSEndpointAliases {
		if !mtlsAliasEndpointEnabled(key, in) {
			return fmt.Errorf("discovery: mtls endpoint alias %q names an endpoint the OP does not advertise", key)
		}
	}
	return nil
}

//nolint:cyclop // Each supported alias has an explicit endpoint and feature gate.
func mtlsAliasEndpointEnabled(key string, in Input) bool {
	switch key {
	case "token_endpoint":
		return in.Endpoints.Token != ""
	case "introspection_endpoint":
		return in.Features.Introspect && in.Endpoints.Introspect != ""
	case "revocation_endpoint":
		return in.Features.Revoke && in.Endpoints.Revoke != ""
	case "userinfo_endpoint":
		return admitOpenIDScope(in.GrantsSupported) && in.Endpoints.UserInfo != ""
	case "registration_endpoint":
		return advertisesRegistration(in) && in.Endpoints.Register != ""
	case "device_authorization_endpoint":
		return in.Features.DeviceCodeGrant && in.Endpoints.DeviceAuthorization != ""
	case "pushed_authorization_request_endpoint":
		return in.Features.PAR && in.Endpoints.PAR != ""
	case "backchannel_authentication_endpoint":
		return in.Features.CIBAGrant && in.Endpoints.Backchannel != ""
	default:
		return false
	}
}

// ValidateIssuer enforces the OIDC Discovery 1.0 §3 / FAPI 2.0 §5.4
// shape constraints on the issuer URL. The accepted shape is the
// canonical form an RP can use for byte-exact comparison under
// RFC 9207 mix-up defense: an absolute https URL with a non-empty
// lowercase authority, no default port, no query, no fragment, no
// trailing slash, and a canonical path (no ".." / "." segments and
// no duplicate slashes). Loopback IP literals (127.0.0.0/8 and
// [::1]) are exempted from the https requirement so a development
// boot can use a plain-text scheme; production deployments are
// still required to publish the issuer over TLS. The textual host
// "localhost" is NOT in the carve-out because it can be DNS-hijacked
// (RFC 8252 §7.3 reasoning); [ValidateIssuerWithLocalhostName] admits it
// for callers that opted in explicitly.
//
// The validator is invoked by [Build] (defense in depth: op.WithIssuer
// performs the same check at the option site, but a future regression
// that loosens the option-layer rule must not silently land in the
// wire metadata).
func ValidateIssuer(raw string) error {
	return ValidateIssuerWithLocalhostName(raw, false)
}

// ValidateIssuerWithLocalhostName is [ValidateIssuer] with the textual
// host "localhost" admitted alongside the loopback IP literals when
// allowLocalhostName is true. The caller is expected to gate that on an
// explicit opt-in, because the DNS-hijack reasoning the default rests on
// does not stop being true — it is only acceptable on a developer's
// machine.
//
// The carve-out exists because two rules that are each correct do not
// leave a local passkey deployment anywhere to stand: WebAuthn requires
// a Relying Party ID that is a domain, browsers reject an IP literal for
// it, and the strict issuer rule rejects every http host that is not one.
func ValidateIssuerWithLocalhostName(raw string, allowLocalhostName bool) error {
	if raw == "" {
		return fmt.Errorf("%w: empty issuer", ErrIssuerInvalid)
	}
	// JSON replaces such a byte, so tokens would name another issuer.
	if !utf8.ValidString(raw) {
		return fmt.Errorf("%w: must be valid UTF-8", ErrIssuerInvalid)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: parse: %w", ErrIssuerInvalid, err)
	}
	if err := validateIssuerStructure(raw, u); err != nil {
		return err
	}
	if err := validateIssuerCanonicalForm(raw, u); err != nil {
		return err
	}
	return validateIssuerScheme(u, allowLocalhostName)
}

// validateIssuerStructure enforces the URL-shape rules: absolute,
// a host name, no userinfo, a usable port if any, no query, no fragment,
// no trailing slash.
func validateIssuerStructure(raw string, u *url.URL) error {
	if !u.IsAbs() {
		return fmt.Errorf("%w: must be absolute", ErrIssuerInvalid)
	}
	if u.Host == "" {
		return fmt.Errorf("%w: must carry an authority (non-empty host)", ErrIssuerInvalid)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%w: must carry a host name", ErrIssuerInvalid)
	}
	if u.User != nil {
		return fmt.Errorf("%w: must not carry userinfo", ErrIssuerInvalid)
	}
	if err := validateIssuerPort(u); err != nil {
		return err
	}
	if u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("%w: must not carry a query", ErrIssuerInvalid)
	}
	// url.Parse drops an empty fragment, so look for the marker itself.
	if strings.Contains(raw, "#") {
		return fmt.Errorf("%w: must not carry a fragment", ErrIssuerInvalid)
	}
	if strings.HasSuffix(u.Path, "/") {
		// OIDC Discovery 1.0 §3 / RFC 8414 §3 forbid both a bare
		// trailing slash ("https://idp.example.com/") and a trailing
		// slash on a non-empty path ("https://idp.example.com/oidc/")
		// because the issuer identifier is concatenated verbatim with
		// "/.well-known/..." to produce the configuration URI.
		return fmt.Errorf("%w: must not end with a trailing slash", ErrIssuerInvalid)
	}
	return nil
}

// validateIssuerPort refuses "host:" and a port outside 1-65535.
func validateIssuerPort(u *url.URL) error {
	port := u.Port()
	if port == "" {
		if strings.HasSuffix(u.Host, ":") {
			return fmt.Errorf("%w: must not carry an empty port", ErrIssuerInvalid)
		}
		return nil
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("%w: port must be between 1 and 65535", ErrIssuerInvalid)
	}
	return nil
}

// validateIssuerCanonicalForm enforces RFC 3986 §3.2.2 / §6.2.2.1
// normalisation: lowercase scheme, lowercase authority, canonical path
// (no "..", ".", or duplicate slashes).
func validateIssuerCanonicalForm(raw string, u *url.URL) error {
	// url.Parse normalizes u.Scheme to lowercase, so an uppercase
	// scheme in raw input ("HTTPS://...") would slip past a u.Scheme
	// check. Inspect the raw prefix instead.
	if i := strings.Index(raw, ":"); i > 0 {
		if rawScheme := raw[:i]; rawScheme != strings.ToLower(rawScheme) {
			return fmt.Errorf("%w: scheme must be lowercase", ErrIssuerInvalid)
		}
	}
	// u.Host preserves the raw host:port casing. Reject any uppercase
	// in the authority so the published issuer matches the RFC 3986
	// §3.2.2 / §6.2.2.1 normalized form an RP would compare against.
	if u.Host != strings.ToLower(u.Host) {
		return fmt.Errorf("%w: host must be lowercase", ErrIssuerInvalid)
	}
	// The router matches decoded paths, so nothing would answer at the URLs
	// published under an escaped slash.
	if strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
		return fmt.Errorf("%w: path must not contain an escaped slash (%%2F)", ErrIssuerInvalid)
	}
	if u.Path != "" {
		// Reject ".." / "." segments and duplicate slashes. These
		// confuse the issuer concatenation that produces the
		// .well-known URI and defeat byte-exact comparison.
		if cleaned := path.Clean(u.Path); cleaned != u.Path {
			return fmt.Errorf("%w: path must be canonical (no '..', '.', or duplicate slashes)", ErrIssuerInvalid)
		}
	}
	return nil
}

// validateIssuerScheme enforces the scheme-specific rules: https with
// no default port, or http restricted to loopback IP literals — plus the
// textual "localhost" when the caller opted in.
func validateIssuerScheme(u *url.URL, allowLocalhostName bool) error {
	switch u.Scheme {
	case "https":
		if u.Port() == "443" {
			return fmt.Errorf("%w: must omit the default https port (:443)", ErrIssuerInvalid)
		}
		return nil
	case "http":
		if u.Port() == "80" {
			return fmt.Errorf("%w: must omit the default http port (:80)", ErrIssuerInvalid)
		}
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		if allowLocalhostName && u.Hostname() == "localhost" {
			return nil
		}
		return fmt.Errorf("%w: http scheme is permitted only for loopback IP literals (127.0.0.0/8 / [::1])", ErrIssuerInvalid)
	default:
		return fmt.Errorf("%w: scheme %q is not permitted", ErrIssuerInvalid, u.Scheme)
	}
}

// isLoopbackHost reports whether host is a loopback IP literal: the
// canonical loopback IPv4 address 127.0.0.1, the entire 127.0.0.0/8
// block (some test setups bind 127.0.0.2), or the IPv6 loopback ::1.
// The textual host "localhost" is intentionally NOT recognized because
// DNS resolution for "localhost" can be hijacked (RFC 8252 §7.3); a
// development boot binding loopback uses the IP literal directly. The
// check is closed: any host that does not match falls through to the
// production-grade https-only path.
func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// Build returns a [Document] populated from in. Absolute URLs are formed
// by joining the issuer, mount prefix, and endpoint paths. The function
// is total: callers that need to surface a configuration error from a
// malformed issuer call [ValidateIssuer] before [Build]. The op-layer
// wiring runs the validator in [op.New] so a misconfigured issuer
// surfaces at construction time, not the first /.well-known fetch.
func Build(in Input) Document {
	doc := newBaseDocument(in)
	applyFeatureEndpoints(in, &doc)
	applyJARFeature(in, &doc)
	applyDPoPFeature(in, &doc)
	applyMTLSFeature(in, &doc)
	applyProfileNarrowing(in, &doc)
	applyDynamicRegistration(in, &doc)
	applyJARMFeature(in, &doc)
	applyEndpointAuthMirrors(in, &doc)
	doc.RequirePushedAuthorizationRequests = in.RequirePAR
	applyClaimsSupported(in, &doc)
	applyACRValuesSupported(in, &doc)
	applyAuthorizationDetailsTypesSupported(in, &doc)
	applyIDJAGFeature(in, &doc)
	doc.ClientIDMetadataDocumentSupported = in.ClientIDMetadataDocuments
	applyEncryptionFeature(in, &doc)
	applyCIBAFeature(in, &doc)
	applyStaticMetadata(in, &doc)
	return doc
}

// applyCIBAFeature publishes the CIBA Core 1.0 §3 metadata fields when
// the OP is configured to accept the CIBA grant. The
// backchannel_authentication_endpoint URL is built from the issuer +
// mount prefix + endpoint path the same way the other endpoints are.
// The token delivery modes list is fixed at ["poll"] because the OP
// implements poll mode only; ping and push are reserved for a future
// release. The user-code support flag is false because the library has
// no OP-managed code registry to validate against; the endpoint refuses
// a non-empty user_code to match what this flag advertises. The request-object signing alg list is
// emitted only when JAR is also enabled because a CIBA request object
// shares the JAR verifier; the list mirrors the JAR alg posture so a
// single rotation flows to both surfaces.
func applyCIBAFeature(in Input, doc *Document) {
	if !in.Features.CIBAGrant {
		return
	}
	doc.BackchannelAuthenticationEndpoint = join(in.Issuer, in.MountPrefix, in.Endpoints.Backchannel)
	doc.BackchannelTokenDeliveryModesSupported = []string{"poll"}
	doc.BackchannelUserCodeParameterSupported = false
	if in.Features.JAR {
		doc.BackchannelAuthenticationRequestSigningAlgValuesSupported = clientSigningAlgs(in)
	}
}

// applyEncryptionFeature publishes the five
// *_encryption_alg_values_supported and *_encryption_enc_values_supported
// pairs, each on the capability that actually decides whether the OP
// can serve it.
//
// The direction matters. id_token / userinfo / authorization (JARM) /
// introspection are encrypted *to* the relying party, using a key taken
// from that party's JWKS, so the OP needs no encryption key of its own
// to serve them; they are gated by their own protocol feature, or by a
// grant that admits the openid scope, and by nothing else.
// request_object travels the other way — it is encrypted to the OP —
// so it is advertised only when the OP holds a decryption keyset
// ([Features.EncryptionInbound]) and an endpoint takes request objects.
//
// The direction also decides which alg list applies. The outbound four
// negotiate against a key the relying party owns, so the embedder's
// full narrowed subset is advertisable. request_object negotiates
// against a key the OP owns, so it is further intersected down to
// [Input.InboundEncryptionAlgsSupported] — the algs some configured
// decryption key can actually serve. Advertising the wider list there
// would send an RP that picked, say, an ECDH-ES variant looking for an
// EC recipient the OP's JWKS does not contain, and the request object
// it built anyway would come back as an undiagnosable
// invalid_request_object.
//
// The alg / enc lists are the embedder's narrowed subset (or the
// closed default when no narrowing was applied). An empty list
// on either side means no pair can be negotiated, so nothing is
// advertised.
func applyEncryptionFeature(in Input, doc *Document) {
	algs := slices.Clone(in.EncryptionAlgsSupported)
	encs := slices.Clone(in.EncryptionEncsSupported)
	if len(algs) == 0 || len(encs) == 0 {
		return
	}

	if admitOpenIDScope(in.GrantsSupported) {
		doc.IDTokenEncryptionAlgValuesSupported = algs
		doc.IDTokenEncryptionEncValuesSupported = encs
		doc.UserInfoEncryptionAlgValuesSupported = algs
		doc.UserInfoEncryptionEncValuesSupported = encs
	}

	if in.Features.JARM {
		doc.AuthorizationEncryptionAlgValuesSupported = algs
		doc.AuthorizationEncryptionEncValuesSupported = encs
	}
	if in.Features.Introspect {
		doc.IntrospectionEncryptionAlgValuesSupported = algs
		doc.IntrospectionEncryptionEncValuesSupported = encs
	}
	inbound := slices.Clone(in.InboundEncryptionAlgsSupported)
	if in.Features.EncryptionInbound && takesRequestObject(in) && len(inbound) > 0 {
		doc.RequestObjectEncryptionAlgValuesSupported = inbound
		doc.RequestObjectEncryptionEncValuesSupported = encs
	}
}

// admitOpenIDScope reports whether one of grants can issue an ID Token and an
// access token that /userinfo accepts. client_credentials and jwt-bearer
// refuse the openid scope, and /userinfo refuses their access tokens.
func admitOpenIDScope(grants []string) bool {
	return slices.ContainsFunc(grants, func(g string) bool {
		return g != "client_credentials" && g != "urn:ietf:params:oauth:grant-type:jwt-bearer"
	})
}

// newBaseDocument seeds the document with the fields every OP publishes
// regardless of its feature toggles, then layers the authorization-
// endpoint family on top ([applyAuthorizeEndpoint]). Subsequent helpers
// add the remaining feature-conditional fields.
func newBaseDocument(in Input) Document {
	doc := Document{
		Issuer:        in.Issuer,
		TokenEndpoint: join(in.Issuer, in.MountPrefix, in.Endpoints.Token),
		JWKSURI:       join(in.Issuer, in.MountPrefix, in.Endpoints.JWKS),
		// RFC 8414 §2 marks response_types_supported REQUIRED with no
		// carve-out, so the member stays on the wire even for an OP that
		// mounts no authorization endpoint. The empty array is the honest
		// value there: no response_type is accepted at all.
		ResponseTypesSupported:            []string{},
		GrantTypesSupported:               in.GrantsSupported,
		SubjectTypesSupported:             subjectTypesFor(in.PairwiseEnabled),
		IDTokenSigningAlgValuesSupported:  []string{issuingAlg(in)},
		ScopesSupported:                   append([]string(nil), in.ScopesSupported...),
		TokenEndpointAuthMethodsSupported: defaultAuthMethods(in.AuthMethodsSupported),
		BackchannelLogoutSessionSupported: false,
	}
	if admitOpenIDScope(in.GrantsSupported) {
		doc.UserInfoEndpoint = join(in.Issuer, in.MountPrefix, in.Endpoints.UserInfo)
		doc.UserInfoSigningAlgValuesSupported = []string{issuingAlg(in)}
	}
	applyAuthorizeEndpoint(in, &doc)
	return doc
}

// applyAuthorizeEndpoint publishes the members that describe /authorize and
// what exists only beside it. RFC 8414 §2 ties authorization_endpoint to the
// grants that use it; the parameters, response modes and response parameters
// of that endpoint follow it.
//
// Back-Channel Logout is advertised here because a new client can only gain a
// session, and so a logout token, through /authorize.
func applyAuthorizeEndpoint(in Input, doc *Document) {
	if !in.Features.AuthorizeEndpoint {
		return
	}
	doc.AuthorizationEndpoint = join(in.Issuer, in.MountPrefix, in.Endpoints.Authorize)
	doc.EndSessionEndpoint = join(in.Issuer, in.MountPrefix, in.Endpoints.EndSession)
	doc.ResponseTypesSupported = []string{"code"}
	// "form_post" keeps the response out of access logs and Referer headers;
	// [applyJARMFeature] adds the "*.jwt" modes.
	doc.ResponseModesSupported = []string{"query", "form_post"}
	doc.CodeChallengeMethodsSupported = []string{"S256"}
	doc.PromptValuesSupported = promptValuesFor(in.PromptCreate)
	doc.ClaimsParameterSupported = in.ClaimsParameterSupported
	// RFC 9207: every authorization response carries "iss".
	doc.AuthorizationResponseIssParameterSupported = true
	doc.BackchannelLogoutSupported = true
}

// subjectTypesFor returns the subject_types_supported slice. OIDC Core
// 1.0 §8 lists "public" as always-supported and adds "pairwise" only
// when the OP can actually issue per-RP subject identifiers; an OP
// that advertises pairwise without the wire-side capability would lie
// to RPs and be skipped by conformance tooling.
func subjectTypesFor(pairwiseEnabled bool) []string {
	if pairwiseEnabled {
		return []string{"public", "pairwise"}
	}
	return []string{"public"}
}

// promptValuesFor returns the prompt_values_supported slice: the four
// OIDC Core 1.0 §3.1.2.1 values, plus "create" (Initiating User
// Registration 1.0) only when the OP can actually run a registration
// flow, so a value the authorization endpoint would reject is never
// advertised.
func promptValuesFor(createEnabled bool) []string {
	values := []string{"none", "login", "consent", "select_account"}
	if createEnabled {
		values = append(values, "create")
	}
	return values
}

// applyFeatureEndpoints publishes the per-feature endpoint URLs
// (PAR / introspection / revocation / device_authorization). Each URL
// is gated on its feature flag so a deployment that does not advertise
// the feature keeps the field absent from the wire.
func applyFeatureEndpoints(in Input, doc *Document) {
	if in.Features.PAR {
		doc.PushedAuthorizationRequestEndpoint = join(in.Issuer, in.MountPrefix, in.Endpoints.PAR)
	}
	if in.Features.Introspect {
		doc.IntrospectionEndpoint = join(in.Issuer, in.MountPrefix, in.Endpoints.Introspect)
	}
	if in.Features.Revoke {
		doc.RevocationEndpoint = join(in.Issuer, in.MountPrefix, in.Endpoints.Revoke)
	}
	if in.Features.DeviceCodeGrant {
		doc.DeviceAuthorizationEndpoint = join(in.Issuer, in.MountPrefix, in.Endpoints.DeviceAuthorization)
	}
	if in.GrantManagementEnabled {
		doc.GrantManagementEndpoint = join(in.Issuer, in.MountPrefix, in.Endpoints.GrantManagement)
		doc.GrantManagementActionsSupported = grantManagementActions(in)
		doc.GrantManagementActionRequired = in.GrantManagementActionRequired && in.Features.AuthorizeEndpoint
	}
}

// grantManagementActions returns the advertised actions. Without /authorize
// only those of the grant management endpoint remain: "create", "replace" and
// "merge" are values of an authorization request parameter.
func grantManagementActions(in Input) []string {
	if in.Features.AuthorizeEndpoint {
		return slices.Clone(in.GrantManagementActions)
	}
	var out []string
	for _, action := range in.GrantManagementActions {
		if action == "query" || action == "revoke" {
			out = append(out, action)
		}
	}
	return out
}

// takesRequestObject reports whether an endpoint of this OP reads a request
// object: /authorize and /par, or the CIBA endpoint.
func takesRequestObject(in Input) bool {
	return in.Features.JAR && (in.Features.AuthorizeEndpoint || in.Features.CIBAGrant)
}

// applyJARFeature publishes the RFC 9101 request-object metadata when an
// endpoint takes request objects.
//
// Wire-shape detail: "request_uri" is honoured in two forms. The
// RFC 9126 §2.2 PAR form (urn:ietf:params:oauth:request_uri:*) is
// resolved from the pushed record, and a generic https URL is fetched
// by the authorize endpoint under the RFC 9101 §10.2 posture —
// https-only (http behind the private-network opt-in), cloud-metadata
// and private-range SSRF deny-list at both URL and dial time, no
// redirects, JWS media types only, bounded body and timeout. Both
// discovery booleans below are therefore TRUE on their own terms.
// Embedders that want a narrower advertisement override the document
// via [op.WithDiscoveryMetadata].
func applyJARFeature(in Input, doc *Document) {
	if !takesRequestObject(in) {
		return
	}
	doc.RequestParameterSupported = true
	// RFC 9101 §10.1: the JWS algs the verifier accepts on request objects,
	// narrowed by the active profile. A client narrows further with
	// [op/store.Client.RequestObjectSigningAlg].
	doc.RequestObjectSigningAlgValuesSupported = clientSigningAlgs(in)
	// The CIBA endpoint takes "request" but not "request_uri", and has its
	// own rule for unsigned requests.
	if !in.Features.AuthorizeEndpoint {
		return
	}
	doc.RequireSignedRequestObject = in.RequireSignedRequestObject
	doc.RequestURIParameterSupported = true
	// RFC 9101 §5.2.2 leaves the registration policy to the OP; the
	// library is strict (FAPI 2.0 Message Signing posture) and refuses
	// any fetched request_uri the client has not preregistered — a
	// byte-equal match against its registered list, no prefix or pattern
	// matching. That allowlist is what bounds the by-reference fetch
	// described above to destinations the operator accepted at
	// registration time, so the advertisement names an enforced
	// constraint. PAR URNs are outside it by construction: the OP minted
	// them itself at /par and resolves them from its own store without
	// any outbound request.
	doc.RequireRequestURIRegistration = true
}

// applyDPoPFeature publishes the RFC 9449 §5.1 alg list when DPoP is
// enabled, listing the proof algorithms the DPoP verifier accepts.
func applyDPoPFeature(in Input, doc *Document) {
	if !in.Features.DPoP {
		return
	}
	doc.DPoPSigningAlgValuesSupported = dpop.SupportedProofAlgs()
}

// applyMTLSFeature publishes the RFC 8705 §2 client authentication
// methods, the §3 binding signal and (when supplied) the §5 endpoint
// aliases. It runs before profile narrowing and the introspection /
// revocation mirrors, so all three auth-method lists carry the two
// methods together. Aliases stay absent when MTLS itself is disabled
// even if the embedder pre-staged the option, so a feature toggle never
// leaks the alias map.
func applyMTLSFeature(in Input, doc *Document) {
	if !in.Features.MTLS {
		return
	}
	for _, method := range []string{"tls_client_auth", "self_signed_tls_client_auth"} {
		if !slices.Contains(doc.TokenEndpointAuthMethodsSupported, method) {
			doc.TokenEndpointAuthMethodsSupported = append(doc.TokenEndpointAuthMethodsSupported, method)
		}
	}
	// RFC 8705 §3.3: the OP signals that it issues certificate-bound
	// access tokens; clients use it to decide whether to present a
	// certificate at /token in the first place.
	doc.TLSClientCertificateBoundAccessTokens = true
	// RFC 8705 §5: an OP that serves separate hostnames for its
	// mTLS-required endpoints publishes the alternative URLs here.
	// The field is published only when the embedder supplied at least
	// one alias; an MTLS-enabled deployment that fronts a single
	// hostname keeps this absent (the canonical *_endpoint values are
	// already mTLS-capable).
	if len(in.Metadata.MTLSEndpointAliases) > 0 {
		doc.MTLSEndpointAliases = maps.Clone(in.Metadata.MTLSEndpointAliases)
	}
}

// applyProfileNarrowing intersects the token-endpoint auth methods
// against the active profile's allow-list (FAPI 2.0 §3.1.3). The
// narrowing runs before the introspect / revoke mirrors so a single
// toggle keeps the three lists in lock-step.
func applyProfileNarrowing(in Input, doc *Document) {
	if len(in.ProfileAllowedAuthMethods) == 0 {
		return
	}
	doc.TokenEndpointAuthMethodsSupported = intersect(
		doc.TokenEndpointAuthMethodsSupported,
		in.ProfileAllowedAuthMethods,
	)
}

// advertisesRegistration reports whether a registration can succeed. The
// endpoint admits only authorization_code clients and their refresh_token;
// without that grant it stays mounted for the clients that already exist.
func advertisesRegistration(in Input) bool {
	return in.Features.DynamicRegistration && in.Features.AuthorizeEndpoint
}

// applyDynamicRegistration publishes the registration endpoint and its auth
// methods.
func applyDynamicRegistration(in Input, doc *Document) {
	if !advertisesRegistration(in) {
		return
	}
	doc.RegistrationEndpoint = join(in.Issuer, in.MountPrefix, in.Endpoints.Register)
	doc.RegistrationEndpointAuthMethodsSupported = []string{"initial_access_token"}
	if in.DynamicRegistrationOpen {
		doc.RegistrationEndpointAuthMethodsSupported = append(doc.RegistrationEndpointAuthMethodsSupported, "none")
	}
}

// applyJARMFeature publishes the four *.jwt response modes plus the
// signing-alg list (the single issuing alg) when JARM is enabled. The
// legacy "query" / "form_post" entries come from [newBaseDocument];
// this helper appends the JWT variants on top so a deployment without
// JARM still advertises form_post, and drops the plain entries when the
// profile makes JARM mandatory.
func applyJARMFeature(in Input, doc *Document) {
	if !in.Features.JARM {
		return
	}
	if in.RequireJARMResponseMode {
		doc.ResponseModesSupported = nil
	}
	doc.ResponseModesSupported = append(doc.ResponseModesSupported,
		"query.jwt", "fragment.jwt", "form_post.jwt", "jwt")
	// The OP issues with one alg, so the field stays single-valued.
	doc.AuthorizationSigningAlgValuesSupported = []string{issuingAlg(in)}
}

// issuingAlg returns the OP's issuing JWS alg, defaulting to ES256.
func issuingAlg(in Input) string {
	if in.SigningAlg == "" {
		return "ES256"
	}
	return in.SigningAlg
}

// applyEndpointAuthMirrors copies the token-endpoint auth methods onto
// the introspection / revocation endpoints (RFC 8414 §2) and emits each
// endpoint's assertion-bearing alg list (RFC 8414 §2 / FAPI 2.0 §5.4 /
// OIDC Core §9) when one of those methods survives profile narrowing.
// The three endpoints share one assertion alg allow-list. The mirrors
// run AFTER every feature-driven extension so a single toggle of either
// feature keeps the lists in lock-step.
func applyEndpointAuthMirrors(in Input, doc *Document) {
	if in.Features.Introspect {
		doc.IntrospectionEndpointAuthMethodsSupported = confidentialAuthMethods(
			doc.TokenEndpointAuthMethodsSupported,
		)
		if containsAssertionBearingMethod(doc.IntrospectionEndpointAuthMethodsSupported) {
			doc.IntrospectionEndpointAuthSigningAlgValuesSupported = clientSigningAlgs(in)
		}
		// RFC 9701 §6: advertise the alg values the OP signs JWT-
		// formatted introspection responses with. The list mirrors
		// the ID-token / JARM posture because the signing key is
		// shared.
		doc.IntrospectionSigningAlgValuesSupported = []string{issuingAlg(in)}
	}
	if in.Features.Revoke {
		doc.RevocationEndpointAuthMethodsSupported = slices.Clone(
			doc.TokenEndpointAuthMethodsSupported,
		)
		if containsAssertionBearingMethod(doc.RevocationEndpointAuthMethodsSupported) {
			doc.RevocationEndpointAuthSigningAlgValuesSupported = clientSigningAlgs(in)
		}
	}
	if containsAssertionBearingMethod(doc.TokenEndpointAuthMethodsSupported) {
		doc.TokenEndpointAuthSigningAlgValuesSupported = clientSigningAlgs(in)
	}
}

// clientSigningAlgs returns the JWS alg list advertised for client-signed
// input: [Input.ClientSigningAlgs] when the profile narrows it, the
// project-wide allow-list otherwise.
func clientSigningAlgs(in Input) []string {
	if len(in.ClientSigningAlgs) > 0 {
		return slices.Clone(in.ClientSigningAlgs)
	}
	return jose.AllowedAlgorithmNames()
}

func confidentialAuthMethods(methods []string) []string {
	out := make([]string, 0, len(methods))
	for _, method := range methods {
		if method == "none" {
			continue
		}
		out = append(out, method)
	}
	return out
}

// applyClaimsSupported copies the embedder-supplied claims_supported
// list onto the document. Nil keeps the field omitted (the json
// omitempty tag covers both nil and empty slices) so the legacy wire
// shape is preserved when the option is not set; a non-nil empty slice
// round-trips as a non-nil empty slice through slices.Clone.
func applyClaimsSupported(in Input, doc *Document) {
	if in.ClaimsSupported == nil {
		return
	}
	doc.ClaimsSupported = slices.Clone(in.ClaimsSupported)
}

// applyACRValuesSupported publishes the OIDC Discovery 1.0 §3
// "acr_values_supported" array when the embedder opted in through
// op.WithACRValuesSupported. A non-nil slice is cloned so the wire
// output cannot be mutated through the caller's backing array;
// nil and empty are equivalent (the omitempty JSON tag drops both).
func applyACRValuesSupported(in Input, doc *Document) {
	if len(in.ACRValuesSupported) == 0 {
		return
	}
	doc.ACRValuesSupported = slices.Clone(in.ACRValuesSupported)
}

// applyAuthorizationDetailsTypesSupported publishes the RFC 9396 §10
// authorization_details_types_supported array when the embedder
// registered any types via op.WithAuthorizationDetailTypes. A non-nil
// slice is cloned; nil / empty stays omitted.
func applyAuthorizationDetailsTypesSupported(in Input, doc *Document) {
	if len(in.AuthorizationDetailsTypesSupported) == 0 {
		return
	}
	doc.AuthorizationDetailsTypesSupported = slices.Clone(in.AuthorizationDetailsTypesSupported)
}

// applyIDJAGFeature publishes the ID-JAG metadata: the grant profile only
// when an ID-JAG issuer is trusted (advertising it otherwise names a
// profile the token endpoint cannot redeem), and the requested token type
// only when token exchange issues ID-JAGs. id_jag_signing_alg_values_supported
// stays absent: the draft would require RS256 there, and the OP signs ES256.
func applyIDJAGFeature(in Input, doc *Document) {
	if in.IDJAGGrantProfile {
		doc.AuthorizationGrantProfilesSupported = []string{"urn:ietf:params:oauth:grant-profile:id-jag"}
	}
	if in.IDJAGIssuance {
		doc.IdentityChainingRequestedTokenTypesSupported = []string{"urn:ietf:params:oauth:token-type:id-jag"}
	}
}

// applyStaticMetadata copies the static RFC 8414 §2 metadata the
// embedder supplied through op.WithDiscoveryMetadata. The op layer has
// already rejected any Metadata.Extra key that collides with an
// OP-controlled field name, so the builder copies values verbatim.
// Empty strings and nil / empty slices stay omitted by virtue of the
// json:",omitempty" tag.
func applyStaticMetadata(in Input, doc *Document) {
	doc.ServiceDocumentation = in.Metadata.ServiceDocumentation
	doc.OPPolicyURI = in.Metadata.OPPolicyURI
	doc.OPTermsOfServiceURI = in.Metadata.OPTermsOfServiceURI
	if len(in.Metadata.UILocalesSupported) > 0 {
		doc.UILocalesSupported = slices.Clone(in.Metadata.UILocalesSupported)
	}
	if len(in.Metadata.Extra) > 0 {
		doc.Extra = maps.Clone(in.Metadata.Extra)
	}
}

// OPControlledFieldNames returns the JSON tag names of every field on
// [Document] that the OP itself populates. Embedders MUST NOT supply
// any of these names through [Metadata.Extra]; the op layer consults
// this list at construction time to surface a configuration error from
// op.New rather than silently dropping or overwriting the embedder's
// value at marshal time.
//
// The list is recomputed via reflection over the [Document] struct
// tags on every call so it stays in lock-step with the wire shape:
// adding a new field to [Document] automatically extends the
// deny-list. The reflection walk runs at op.New construction time
// only, so the per-call cost is negligible and a package-level cache
// is unnecessary.
//
// The four typed metadata fields ([Document.ServiceDocumentation] etc.)
// ARE included in the deny-list because the embedder supplies them
// through the named [Metadata] members rather than through Extra; an
// Extra entry whose key is "service_documentation" would create two
// sources of truth.
func OPControlledFieldNames() []string {
	t := reflect.TypeOf(Document{})
	out := make([]string, 0, t.NumField())
	for i := range t.NumField() {
		tag := t.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			continue
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// containsAssertionBearingMethod reports whether methods includes a
// client authentication method whose proof is a JWT (private_key_jwt
// per RFC 7523 §3 or client_secret_jwt per RFC 7523 §3.1). The two
// methods are the only ones in the registry that consume the
// "client_assertion_type" parameter, so the alg advertisement applies
// to them and only them.
func containsAssertionBearingMethod(methods []string) bool {
	for _, m := range methods {
		if m == "private_key_jwt" || m == "client_secret_jwt" {
			return true
		}
	}
	return false
}

// join concatenates issuer + mountPrefix + endpoint into an absolute URL,
// handling the slash-collapsing edge cases. Empty endpoint segments are
// omitted; both issuer and mountPrefix are expected to be non-empty by
// the time Build is called.
func join(issuer, mountPrefix, endpoint string) string {
	if endpoint == "" {
		return ""
	}
	issuer = strings.TrimRight(issuer, "/")
	if mountPrefix == "/" {
		mountPrefix = ""
	} else {
		mountPrefix = strings.TrimRight(mountPrefix, "/")
	}
	if !strings.HasPrefix(endpoint, "/") {
		endpoint = "/" + endpoint
	}
	return issuer + mountPrefix + endpoint
}

// defaultAuthMethods returns the auth-method advertisement, falling back
// to the v1.0 baseline when the caller does not supply an override. The
// baseline lists the symmetric secret methods, private_key_jwt, and the
// public-client "none" method (OIDC Core §9 / RFC 7523 §3) — the OP
// wiring layer always installs the internal/clientauth.PrivateKeyJWTVerifier
// so a client whose metadata names "private_key_jwt" can authenticate out of
// the box. The token endpoint accepts "none" for clients registered as
// public; endpoint-specific mirrors remove it where public callers are not
// permitted.
func defaultAuthMethods(in []string) []string {
	if len(in) == 0 {
		return []string{"client_secret_basic", "client_secret_post", "private_key_jwt", "none"}
	}
	return slices.Clone(in)
}

// intersect returns the elements of base that also appear in keep,
// preserving base's order. It is used by [Build] to apply the active
// [profile.Profile]'s auth-method allow-list without reshuffling the
// list the rest of the builder produced.
func intersect(base, keep []string) []string {
	if len(base) == 0 || len(keep) == 0 {
		return nil
	}
	allow := make(map[string]struct{}, len(keep))
	for _, v := range keep {
		allow[v] = struct{}{}
	}
	out := make([]string, 0, len(base))
	for _, v := range base {
		if _, ok := allow[v]; ok {
			out = append(out, v)
		}
	}
	return out
}
