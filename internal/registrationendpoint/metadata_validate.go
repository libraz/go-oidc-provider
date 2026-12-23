package registrationendpoint

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/discovery"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	internaljose "github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/internal/mtls"
	"github.com/libraz/go-oidc-provider/internal/oidcscope"
	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
	"github.com/libraz/go-oidc-provider/internal/sector"
	"github.com/libraz/go-oidc-provider/op/store"
)

// profilePolicy carries the active profile's narrowing of the
// client-authentication surface. Each nil list leaves the library
// allow-list in force.
type profilePolicy struct {
	authMethods []clientauth.Method
	signingAlgs []internaljose.Algorithm
	// signingAlg is the OP's issuing algorithm; empty means ES256.
	signingAlg string
	// static marks metadata projected from an embedder-supplied seed, so
	// a rejection can point at the seed type that would be accepted.
	static bool
	// profileName names the profile(s) narrowing authMethods; used in
	// static-seed rejections only.
	profileName string
	// mtlsClientAuth admits the RFC 8705 §2 methods; the OP runs with
	// feature.MTLS.
	mtlsClientAuth bool
	// httpsRedirect turns [validateHTTPSRedirects] on.
	httpsRedirect bool
	// profileAdmitsMTLS marks a profile that would admit the RFC 8705 §2
	// methods once feature.MTLS is on; static-seed rejections say so.
	profileAdmitsMTLS bool
	// requireSignedRequestObject reports that every authorization request
	// must carry a signed request object.
	requireSignedRequestObject bool
	// requestObjectEncryptionAlgs lists what the OP can decrypt; nil leaves
	// the JWE policy alone in force.
	requestObjectEncryptionAlgs []string
	// discovery is the document the OP publishes; see
	// [validateServedMembers]. Nil turns that rule off.
	discovery *discovery.Document
	// sectorKept marks an update that leaves the stored pairwise sector's
	// basis alone, so [validatePairwiseMetadata] does not judge it again.
	sectorKept bool
	// jwksFetched marks a jwks the OP fetched, whose unusable keys are
	// ignored: no caller is there to correct them.
	jwksFetched bool
	// jwksKept marks an update that carries the stored jwks, which is not
	// judged again; keyNeedsKept lists what it already had to provide for.
	jwksKept     bool
	keyNeedsKept []jwksRequirement
	// stored is the metadata an update replaces, nil otherwise. A member
	// equal to its stored value is not held against the storage bounds or
	// [validateURISyntax].
	stored *ClientMetadata
	// storedScopes are the scopes of the client an update replaces.
	storedScopes []string
}

// opAlg returns the OP's issuing algorithm, ES256 when unset.
func (p profilePolicy) opAlg() string {
	if p.signingAlg == "" {
		return defaultOPSigningAlg
	}
	return p.signingAlg
}

// validatePolicy enforces the OP's structural rules on client metadata:
// redirect / logout URI shape, the grant + response_type whitelists and
// their consistency, the client-authentication method and its signing
// alg, subject_type, the requested scope set, the JWKS configuration,
// and the JOSE alg / enc values each surface may name (narrowed by
// jwePolicy). It returns the canonicalised metadata (defaults applied,
// scopes parsed) on success and a [validationError] on the first rule
// violation.
//
// The validator does not invoke [Deps.ValidateMetadata]; the handler
// runs that hook after structural validation passes so embedder code
// only sees metadata that already cleared the library checks.
//
// The validator never widens the submitted scope. Filling an omitted
// scope member with a default belongs to the registration path (see
// [defaultScopeIfEmpty]), which is the only path that knows which
// authority admitted the client; a management update therefore reaches
// this function with the scope the client actually submitted, and an
// omitted member stays omitted instead of collecting the OP's catalog.
// iatScopes remains the ceiling every named scope is held against.
func validatePolicy(
	m ClientMetadata,
	allowedGrantTypes []string,
	allowedResponseTypes []string,
	iatScopes []string,
	scopes *scoperegistry.Registry,
	pairwiseEnabled bool,
	allowLocalhostLoopback bool,
	allowInsecureBackchannelLogoutForDev bool,
	jwePolicy internaljose.JWEPolicy,
	profile profilePolicy,
) (ClientMetadata, error) {
	if len(m.RedirectURIs) == 0 {
		return ClientMetadata{}, errInvalidRedirectURI("redirect_uris is required")
	}
	opAlg := profile.opAlg()
	canonical := applyMetadataDefaults(m, allowedResponseTypes, opAlg)
	if err := validateSignedResponseAlg(introspectionSignedResponseSurface(), opAlg, canonical.IntrospectionSignedResponseAlg); err != nil {
		return ClientMetadata{}, err
	}
	canonical.IntrospectionSignedResponseAlg = normalizeSignedResponseAlg(canonical.IntrospectionSignedResponseAlg)
	userInfo := userInfoSignedResponseSurface(canonical.UserInfoEncryptedResponseAlg != "")
	if err := validateSignedResponseAlg(userInfo, opAlg, canonical.UserInfoSignedResponseAlg); err != nil {
		return ClientMetadata{}, err
	}
	canonical.UserInfoSignedResponseAlg = normalizeSignedResponseAlg(canonical.UserInfoSignedResponseAlg)
	publicClient := isPublicAuthMethod(canonical.TokenEndpointAuthMethod)
	checks := []func() error{
		// First, because the redirect rules follow from it.
		func() error { return validateApplicationType(canonical.ApplicationType, profile.stored) },
		func() error {
			return validateRedirectURIs(canonical.RedirectURIs, canonical.ApplicationType, hasImplicitResponseType(canonical.ResponseTypes), allowLocalhostLoopback, publicClient)
		},
		func() error {
			if !profile.httpsRedirect {
				return nil
			}
			return validateHTTPSRedirects(canonical, profile.stored)
		},
		func() error { return validateGrantTypes(canonical.GrantTypes, allowedGrantTypes) },
		func() error { return validateResponseTypes(canonical.ResponseTypes, allowedResponseTypes) },
		func() error {
			return validateGrantResponseTypeConsistency(canonical.GrantTypes, canonical.ResponseTypes)
		},
		func() error { return validateAuthMethod(canonical.TokenEndpointAuthMethod, profile) },
		func() error { return validateTLSClientAuthMetadata(canonical) },
		func() error {
			return validateSigningAlg("token_endpoint_auth_signing_alg", canonical.TokenEndpointAuthSigningAlg, profile.signingAlgs)
		},
		func() error { return validateSubjectType(canonical.SubjectType, pairwiseEnabled) },
		func() error {
			return validateSignedResponseAlg(idTokenSignedResponseSurface(), opAlg, canonical.IDTokenSignedResponseAlg)
		},
		func() error { return validateRequestedScopes(canonical.Scope, profile.storedScopes, iatScopes, scopes) },
		func() error { return validateMetadataURIs(canonical, allowInsecureBackchannelLogoutForDev) },
		func() error {
			return validateSigningAlg("request_object_signing_alg", canonical.RequestObjectSigningAlg, profile.signingAlgs)
		},
		func() error { return validateServedMembers(canonical, profile) },
		func() error {
			decryptable := profile.requestObjectEncryptionAlgs
			if profile.stored != nil && canonical.RequestObjectEncryptionAlg == profile.stored.RequestObjectEncryptionAlg {
				decryptable = nil
			}
			return validateRequestObjectEncryption(canonical.RequestObjectEncryptionAlg, canonical.RequestObjectEncryptionEnc, jwePolicy, decryptable)
		},
		func() error {
			return validateIDTokenResponseEncryption(canonical.IDTokenEncryptedResponseAlg, canonical.IDTokenEncryptedResponseEnc, jwePolicy)
		},
		func() error {
			return validateUserInfoResponseEncryption(canonical.UserInfoEncryptedResponseAlg, canonical.UserInfoEncryptedResponseEnc, jwePolicy)
		},
		func() error {
			return validateAuthorizationResponseEncryption(canonical.AuthorizationEncryptedResponseAlg, canonical.AuthorizationEncryptedResponseEnc, jwePolicy)
		},
		func() error {
			return validateIntrospectionResponseEncryption(canonical.IntrospectionEncryptedResponseAlg, canonical.IntrospectionEncryptedResponseEnc, jwePolicy)
		},
		func() error { return validateJWKSConfiguration(canonical, jwePolicy, profile) },
		func() error {
			if profile.sectorKept {
				return nil
			}
			return validatePairwiseMetadata(canonical, profile.static)
		},
		func() error { return validateDefaultMaxAge(canonical.DefaultMaxAge) },
		func() error {
			return validatePostLogoutRedirectURIs(canonical.PostLogoutRedirectURIs, canonical.ApplicationType, allowLocalhostLoopback, publicClient)
		},
		func() error { return validateURISyntax(canonical, profile.stored) },
		func() error { return validateStorageBounds(canonical, profile.stored) },
	}
	for _, check := range checks {
		if err := check(); err != nil {
			return ClientMetadata{}, err
		}
	}
	return canonical, nil
}

// validateUnpersistedMetadata rules on the standard members the OP
// parses but does not store. Both handlers run it before
// [validatePolicy] so a request that asks for something the OP will not
// deliver is refused at registration time rather than silently accepted
// and quietly ignored.
//
// The members fall into two groups:
//
//   - The JARM signing algorithm. The authorization response's shape is not
//     client-configurable, but the member is held against
//     [validateSignedResponseAlg] exactly like the persisted ones, so a
//     client learns at registration time which shape it will receive.
//   - Per-client enforcement flags. Asking the OP to require DPoP
//     (RFC 9449 §5.2), certificate-bound access tokens (RFC 8705 §3.4),
//     pushed authorization requests (RFC 9126 §6.2) or signed request
//     objects (RFC 9101 §10.5, unless every client must send them) from
//     this client specifically is a hardening the OP applies globally or per
//     presented proof, never per registration. Storing the flag and not
//     enforcing it would leave the client believing a protection is in
//     place, so the request is refused instead. A false value is the
//     protocol default and is accepted as the no-op it is.
func validateUnpersistedMetadata(extras metadataExtras, profile profilePolicy) error {
	opAlg := profile.opAlg()
	if err := validateSignedResponseAlg(authorizationSignedResponseSurface(), opAlg, extras.AuthorizationSignedResponseAlg); err != nil {
		return err
	}
	// Not stored, so an update cannot be compared: a client registered while
	// JARM was on may send the member back.
	if extras.AuthorizationSignedResponseAlg != "" && profile.stored == nil &&
		profile.discovery != nil && len(profile.discovery.AuthorizationSigningAlgValuesSupported) == 0 {
		return errNotServed("authorization_signed_response_alg", "authorization_signing_alg_values_supported")
	}
	if extras.DPoPBoundAccessTokens {
		return errInvalidClientMetadata(
			"dpop_bound_access_tokens true is not supported: the OP binds an access token when the " +
				"request presents a DPoP proof and does not enforce the requirement per client",
		)
	}
	if extras.TLSClientCertificateBoundAccessTokens {
		return errInvalidClientMetadata(
			"tls_client_certificate_bound_access_tokens true is not supported: the OP binds an access " +
				"token when the request presents a client certificate and does not enforce the " +
				"requirement per client",
		)
	}
	if extras.RequirePushedAuthorizationRequests {
		return errInvalidClientMetadata(
			"require_pushed_authorization_requests true is not supported: the OP requires pushed " +
				"authorization requests for every client or none, never per client",
		)
	}
	if extras.RequireSignedRequestObject && !profile.requireSignedRequestObject {
		return errInvalidClientMetadata(
			"require_signed_request_object true is not supported: the OP requires signed request " +
				"objects for every client or none, never per client",
		)
	}
	return nil
}

// signedResponseAlgSurface describes what one *_signed_response_alg
// member may name. The OP holds a single signing algorithm, so "ES256"
// is the only algorithm any surface can ever produce (ES256 unless the
// embedder selected another); whether a surface
// can also produce an unsigned body differs per surface, and a member
// naming a shape its surface never emits is refused rather than
// recorded. See [validateSignedResponseAlg] for the rule.
type signedResponseAlgSurface struct {
	// field is the wire member name, used in the error description.
	field string
	// signed reports whether registering the OP's signing algorithm
	// makes every later response on this surface a JWS.
	signed bool
	// unsigned reports whether registering "none" makes every later
	// response on this surface an unsigned body.
	unsigned bool
	// refusal states why the shape this surface cannot produce is
	// refused. A surface produces at least one of the two shapes, so a
	// single explanation covers whichever half is missing.
	refusal string
}

// idTokenSignedResponseSurface returns the ID Token surface. An ID
// Token is a JWS by definition (OIDC Core 1.0 §2); there is no unsigned
// ID Token for a client to ask for.
func idTokenSignedResponseSurface() signedResponseAlgSurface {
	return signedResponseAlgSurface{
		field:   "id_token_signed_response_alg",
		signed:  true,
		refusal: "the OP always signs an ID Token",
	}
}

// introspectionSignedResponseSurface returns the introspection-response
// surface, whose shape the client selects: a JWT response is emitted when
// the client registers the signed shape and a JSON body otherwise (RFC 9701
// §4). The value is persisted on [ClientMetadata].
func introspectionSignedResponseSurface() signedResponseAlgSurface {
	return signedResponseAlgSurface{
		field:    "introspection_signed_response_alg",
		signed:   true,
		unsigned: true,
	}
}

// authorizationSignedResponseSurface returns the JARM authorization-
// response surface. A JARM response is a JWS on every response mode
// that carries one; the OP does not serve an unsigned JARM body.
func authorizationSignedResponseSurface() signedResponseAlgSurface {
	return signedResponseAlgSurface{
		field:   "authorization_signed_response_alg",
		signed:  true,
		refusal: "the OP always signs a JARM authorization response",
	}
}

// userInfoSignedResponseSurface returns the /userinfo surface for a client
// that did or did not register UserInfo response encryption. The client
// selects the shape, as it does for introspection, except that an encrypted
// response is always signed first (OIDC Core 1.0 §5.3.2).
func userInfoSignedResponseSurface(encryptionRegistered bool) signedResponseAlgSurface {
	return signedResponseAlgSurface{
		field:    "userinfo_signed_response_alg",
		signed:   true,
		unsigned: !encryptionRegistered,
		refusal:  "a UserInfo response encrypted for this client is signed before it is encrypted",
	}
}

// validateSignedResponseAlg admits only the response shape the surface
// actually produces: the single JWS alg the OP signs with where the
// surface emits a JWS, and the explicit "none" where it emits an
// unsigned body. Every other algorithm name is refused because the OP
// holds one signing algorithm, and a shape the surface never produces is
// refused because accepting it would answer 201/200 to a request the OP
// does not act on. Omitting the member names no shape and is always
// accepted; the surface keeps its default.
func validateSignedResponseAlg(surface signedResponseAlgSurface, opAlg, alg string) error {
	switch alg {
	case "":
		return nil
	case "none":
		if surface.unsigned {
			return nil
		}
		return errInvalidClientMetadata(surface.field + " " + httpx.EchoValue(alg) + " is not supported: " + surface.refusal)
	case opAlg:
		if surface.signed {
			return nil
		}
		return errInvalidClientMetadata(surface.field + " " + httpx.EchoValue(alg) + " is not supported: " + surface.refusal)
	default:
		return errInvalidClientMetadata(surface.field + " " + httpx.EchoValue(alg) + " is not supported (the OP signs with " + opAlg + ")")
	}
}

// normalizeSignedResponseAlg maps the explicit unsigned default to the value
// stored for a client that names no alg.
func normalizeSignedResponseAlg(alg string) string {
	if alg == "none" {
		return ""
	}
	return alg
}

func validateDefaultMaxAge(v *int64) error {
	if v != nil && *v < 0 {
		return errInvalidClientMetadata("default_max_age must be a non-negative integer")
	}
	return nil
}

// defaultScopeIfEmpty returns scope unchanged when non-empty; when
// empty it returns the registration-path default joined by spaces.
//
// Only POST /register calls this. Handing a client scopes it did not
// ask for is a property of admitting a new registration, so the RFC
// 7592 update path has no default at all: an update that omits the
// scope member clears the stored value like every other omitted member
// rather than inheriting whichever default the creation path would
// have picked.
//
// The selection order is:
//  1. iatScopes — the IAT-bound allowlist
//     ([store.InitialAccessToken.AllowedScopes]). Operator-issued IAT
//     restrictions win over every other default so a tightly-scoped
//     IAT cannot be widened by a defaulting rule.
//  2. openRegistrationDefaultScopes when openRegistration is true —
//     the embedder-supplied default for open registration. Empty (the
//     zero value) means "no default": the registered client gets
//     [store.Client.Scopes] empty and must request scope explicitly
//     on subsequent /authorize calls.
//  3. scopes.PublicNames() filtered to scopes without an AllowedClients
//     restriction, applied only on the IAT-bound path when the IAT
//     carried no AllowedScopes restriction. Dynamic registrations do
//     not choose their client_id, so client-specific scopes cannot be
//     safely defaulted onto the newly minted client.
//  4. Empty string when no default applies.
//
// The minimum-privilege baseline for open registration is
// deliberate: prior to the
// [op.DynamicRegistration.OpenRegistrationDefaultScopes] surface,
// open mode fell through to the registry's full public scope list,
// which silently widened every dynamically registered client.
// Embedders that rely on a wider default opt in explicitly through
// the option.
func defaultScopeIfEmpty(scope string, iatScopes []string, openRegistration bool, openRegistrationDefaultScopes []string, scopes *scoperegistry.Registry) string {
	if scope != "" {
		return scope
	}
	if len(iatScopes) > 0 {
		return strings.Join(iatScopes, " ")
	}
	if openRegistration {
		if len(openRegistrationDefaultScopes) > 0 {
			return strings.Join(openRegistrationDefaultScopes, " ")
		}
		return ""
	}
	if scopes != nil {
		names := registrationDefaultScopeNames(scopes)
		if len(names) > 0 {
			return strings.Join(names, " ")
		}
	}
	return ""
}

func registrationDefaultScopeNames(scopes *scoperegistry.Registry) []string {
	names := scopes.PublicNames()
	out := names[:0]
	for _, name := range names {
		if scopes.Allows(name, "") {
			out = append(out, name)
		}
	}
	return out
}

// applyMetadataDefaults populates fields the client left blank with
// the library defaults (grant_types defaults to authorization_code per
// RFC 7591 §2, never to the allow-list), returning the canonical metadata the policy
// validator and persistence layer consume.
func applyMetadataDefaults(m ClientMetadata, allowedResponseTypes []string, opAlg string) ClientMetadata {
	out := m
	if len(out.GrantTypes) == 0 {
		out.GrantTypes = []string{"authorization_code"}
	}
	if len(out.ResponseTypes) == 0 {
		out.ResponseTypes = cloneStrings(allowedResponseTypes)
	}
	if out.TokenEndpointAuthMethod == "" {
		out.TokenEndpointAuthMethod = defaultAuthMethod
	}
	if out.SubjectType == "" {
		out.SubjectType = defaultSubjectType
	}
	if out.IDTokenSignedResponseAlg == "" {
		out.IDTokenSignedResponseAlg = opAlg
	}
	if out.ApplicationType == "" {
		out.ApplicationType = defaultApplicationType
	}
	return out
}

// validateApplicationType admits the two values OIDC Dynamic Client
// Registration 1.0 §2 defines, and a stored value sent back unchanged. The
// other rules read an unknown stored value as web.
func validateApplicationType(value string, stored *ClientMetadata) error {
	if value == defaultApplicationType || value == applicationTypeNative ||
		stored != nil && value == stored.ApplicationType {
		return nil
	}
	return errInvalidClientMetadata("application_type must be web or native")
}

// validateGrantTypes enforces the AllowedGrantTypes whitelist. An
// empty allowed slice falls back to the library default
// {"authorization_code", "refresh_token"}; the caller of this helper
// always passes the resolved list from [Deps].
func validateGrantTypes(requested, allowed []string) error {
	return validateAllowed("grant_type", requested, allowed)
}

// validateResponseTypes enforces the AllowedResponseTypes whitelist.
func validateResponseTypes(requested, allowed []string) error {
	return validateAllowed("response_type", requested, allowed)
}

// validateAllowed rejects the first requested value absent from allowed,
// naming field in the error.
func validateAllowed(field string, requested, allowed []string) error {
	for _, v := range requested {
		if !slices.Contains(allowed, v) {
			return errInvalidClientMetadata(field + " " + httpx.EchoValue(v) + " is not allowed")
		}
	}
	return nil
}

// responseTypeTokens splits a space-delimited response_type into the
// presence of its code, token and id_token members.
func responseTypeTokens(rt string) (hasCode, hasToken, hasIDToken bool) {
	toks := strings.Fields(rt)
	return slices.Contains(toks, "code"), slices.Contains(toks, "token"), slices.Contains(toks, "id_token")
}

// validateGrantResponseTypeConsistency enforces the OIDC Core coupling
// between response_type and grant_type. The checks operate on the
// semantic token set of each response_type so "id_token code" and
// "code id_token" are treated identically.
func validateGrantResponseTypeConsistency(grantTypes, responseTypes []string) error {
	hasGrant := func(want string) bool { return slices.Contains(grantTypes, want) }
	for _, rt := range responseTypes {
		hasCode, hasToken, hasIDToken := responseTypeTokens(rt)

		if hasCode && !hasGrant("authorization_code") {
			return errInvalidClientMetadata("response_type " + httpx.EchoValue(rt) + " requires grant_type authorization_code")
		}
		if (hasToken || hasIDToken) && !hasGrant("implicit") {
			return errInvalidClientMetadata("response_type " + httpx.EchoValue(rt) + " requires grant_type implicit")
		}
	}
	return nil
}

// validateAuthMethod rejects token_endpoint_auth_method values the
// library does not implement (client_secret_jwt is rejected because
// the library does not negotiate symmetric JWT algorithms), the RFC 8705
// §2 methods on an OP without feature.MTLS, and any value outside the
// closed set the OP advertises. A non-empty allowed list is the active
// profile's restriction, the same one every runtime client-authentication
// site enforces. For a static seed the message names the active profile
// and the seed types that would be accepted.
func validateAuthMethod(m string, profile profilePolicy) error {
	switch m {
	case string(clientauth.MethodSecretBasic), string(clientauth.MethodSecretPost), string(clientauth.MethodPrivateKeyJWT), string(clientauth.MethodNone):
		return validateProfileAuthMethod(m, profile)
	case string(clientauth.MethodTLSClientAuth), string(clientauth.MethodSelfSignedTLSClientAuth):
		if !profile.mtlsClientAuth {
			msg := "token_endpoint_auth_method " + httpx.EchoValue(m) + " is not supported"
			if profile.static {
				msg += ": mTLS client authentication requires WithFeature(feature.MTLS); " +
					"seed the client as op.TLSClientAuthClient or op.SelfSignedTLSClientAuthClient"
			}
			return errInvalidClientMetadata(msg)
		}
		return validateProfileAuthMethod(m, profile)
	case "client_secret_jwt":
		return errInvalidClientMetadata("token_endpoint_auth_method client_secret_jwt is not supported")
	default:
		return errInvalidClientMetadata("token_endpoint_auth_method " + httpx.EchoValue(m) + " is not supported")
	}
}

// validateProfileAuthMethod refuses a supported method the active profile
// excludes.
func validateProfileAuthMethod(m string, profile profilePolicy) error {
	if len(profile.authMethods) == 0 || slices.Contains(profile.authMethods, clientauth.Method(m)) {
		return nil
	}
	msg := "token_endpoint_auth_method " + httpx.EchoValue(m) + " is not allowed by active profile"
	if profile.static {
		if profile.profileName != "" {
			msg += " " + profile.profileName
		}
		msg += "; seed this client as " + staticSeedTypeHint(profile.authMethods)
		if profile.profileAdmitsMTLS && !profile.mtlsClientAuth {
			msg += ", or as op.TLSClientAuthClient or op.SelfSignedTLSClientAuthClient with WithFeature(feature.MTLS)"
		}
	}
	return errInvalidClientMetadata(msg)
}

// validateTLSClientAuthMetadata enforces RFC 8705 §2: a tls_client_auth
// client registers exactly one tls_client_auth_* matcher, a
// self_signed_tls_client_auth client registers exactly one of jwks and
// jwks_uri, and no other method carries a matcher the OP would store but
// never compare.
func validateTLSClientAuthMetadata(m ClientMetadata) error {
	matcher := mtls.ClientMatcher{
		SubjectDN: m.TLSClientAuthSubjectDN,
		SANDNS:    m.TLSClientAuthSANDNS,
		SANURI:    m.TLSClientAuthSANURI,
		SANIP:     m.TLSClientAuthSANIP,
		SANEmail:  m.TLSClientAuthSANEmail,
	}
	switch m.TokenEndpointAuthMethod {
	case string(clientauth.MethodTLSClientAuth):
		if err := matcher.Validate(); err != nil {
			if errors.Is(err, mtls.ErrMatcherMalformed) {
				return errInvalidClientMetadata("tls_client_auth_san_ip must be an IP address")
			}
			return errInvalidClientMetadata("tls_client_auth requires exactly one of " + tlsClientAuthMatcherFields)
		}
		if m.TLSClientAuthSANURI != "" {
			if u, err := url.Parse(m.TLSClientAuthSANURI); err != nil || !u.IsAbs() {
				return errInvalidClientMetadata("tls_client_auth_san_uri must be an absolute URI")
			}
		}
		return nil
	case string(clientauth.MethodSelfSignedTLSClientAuth):
		if (len(m.JWKs) > 0) == (m.JWKsURI != "") {
			return errInvalidClientMetadata("self_signed_tls_client_auth requires exactly one of jwks or jwks_uri")
		}
	}
	if !errors.Is(matcher.Validate(), mtls.ErrNoMatcherConfigured) {
		return errInvalidClientMetadata(tlsClientAuthMatcherFields + " apply to token_endpoint_auth_method tls_client_auth only")
	}
	return nil
}

// tlsClientAuthMatcherFields names the RFC 8705 §2.1.2 matcher members.
const tlsClientAuthMatcherFields = "tls_client_auth_subject_dn, tls_client_auth_san_dns, " +
	"tls_client_auth_san_uri, tls_client_auth_san_ip or tls_client_auth_san_email"

// staticSeedTypeHint renders the static seed types whose
// token_endpoint_auth_method the profile admits, in a fixed order.
func staticSeedTypeHint(allowed []clientauth.Method) string {
	var types []string
	for _, entry := range []struct {
		methods []clientauth.Method
		seed    string
	}{
		{[]clientauth.Method{clientauth.MethodPrivateKeyJWT}, "op.PrivateKeyJWTClient"},
		{[]clientauth.Method{clientauth.MethodTLSClientAuth}, "op.TLSClientAuthClient"},
		{[]clientauth.Method{clientauth.MethodSelfSignedTLSClientAuth}, "op.SelfSignedTLSClientAuthClient"},
		{[]clientauth.Method{clientauth.MethodSecretBasic, clientauth.MethodSecretPost}, "op.ConfidentialClient"},
		{[]clientauth.Method{clientauth.MethodNone}, "op.PublicClient"},
	} {
		if slices.ContainsFunc(entry.methods, func(m clientauth.Method) bool { return slices.Contains(allowed, m) }) {
			types = append(types, entry.seed)
		}
	}
	if len(types) == 0 {
		return "a client type the profile admits"
	}
	return strings.Join(types, " or ")
}

// validateSigningAlg checks a registered signing algorithm against the
// library-supported set and the profile's client-signing allow-list.
func validateSigningAlg(field, alg string, allowed []internaljose.Algorithm) error {
	if alg == "" {
		return nil
	}
	if _, ok := internaljose.ParseAlgorithm(alg); !ok {
		return errInvalidClientMetadata(field + " " + httpx.EchoValue(alg) + " is not supported")
	}
	if !signingAlgAllowed(alg, allowed) {
		return errInvalidClientMetadata(field + " " + httpx.EchoValue(alg) + " is not allowed by active profile")
	}
	return nil
}

// validateSubjectType rejects "pairwise" when the OP was constructed
// without [op.WithPairwiseSubject] (signalled here by pairwiseEnabled
// being false).
func validateSubjectType(t string, pairwiseEnabled bool) error {
	switch t {
	case store.SubjectModePublic:
		return nil
	case store.SubjectModePairwise:
		if !pairwiseEnabled {
			return errInvalidClientMetadata("subject_type pairwise requires WithPairwiseSubject")
		}
		return nil
	default:
		return errInvalidClientMetadata("subject_type " + httpx.EchoValue(t) + " is not supported")
	}
}

// validateRequestedScopes enforces (1) the IAT-bound AllowedScopes
// allowlist when present, (2) registration in the OP scope catalog, and
// (3) absence of an AllowedClients restriction on dynamic registrations.
// A scope the client already holds passes: the record is sent back as it was.
// An empty Scope value is permitted; defaultScopeIfEmpty decides whether
// the registration path supplies a default before this validator runs.
func validateRequestedScopes(scope string, stored, iatAllowed []string, scopes *scoperegistry.Registry) error {
	for _, s := range scopeNames(scope, stored) {
		if slices.Contains(stored, s) {
			continue
		}
		if len(iatAllowed) > 0 && !slices.Contains(iatAllowed, s) {
			return errInvalidClientMetadata("scope outside IAT allowlist")
		}
		if scopes != nil && !scopes.IsRegistered(s) {
			return errInvalidClientMetadata("scope " + httpx.EchoValue(s) + " is not registered")
		}
		if scopes != nil && !scopes.Allows(s, "") {
			return errInvalidClientMetadata("scope " + httpx.EchoValue(s) + " is restricted to specific clients")
		}
	}
	return nil
}

// scopeNames splits a submitted scope member. The member a read of the client
// returns yields the stored scopes themselves, also where one holds a space.
func scopeNames(scope string, stored []string) []string {
	if len(stored) > 0 && scope == oidcscope.Join(stored) {
		return slices.Clone(stored)
	}
	return oidcscope.Parse(scope)
}

func validateMetadataURIs(m ClientMetadata, allowInsecureBackchannelLogoutForDev bool) error {
	for _, field := range []struct {
		name string
		raw  string
	}{
		{name: "client_uri", raw: m.ClientURI},
		{name: "logo_uri", raw: m.LogoURI},
		{name: "policy_uri", raw: m.PolicyURI},
		{name: "tos_uri", raw: m.TosURI},
		{name: "jwks_uri", raw: m.JWKsURI},
		{name: "sector_identifier_uri", raw: m.SectorIdentifierURI},
		{name: "initiate_login_uri", raw: m.InitiateLoginURI},
	} {
		if err := validateHTTPSAbsoluteURI(field.name, field.raw); err != nil {
			return err
		}
	}
	if err := validateBackchannelLogoutURI(m.BackchannelLogoutURI, allowInsecureBackchannelLogoutForDev); err != nil {
		return err
	}
	if err := validateBackchannelLogoutCoupling(m); err != nil {
		return err
	}
	for _, raw := range m.RequestURIs {
		if err := validateRequestURI("request_uris", raw); err != nil {
			return err
		}
	}
	return nil
}

// validateBackchannelLogoutURI mirrors [validateHTTPSAbsoluteURI]
// for the `backchannel_logout_uri` field, with one carve-out gated
// on [op.WithAllowInsecureOutboundForDev] ([op.OutboundBackchannel]): under the dev
// opt-in, plain-http URLs whose host is a loopback identity
// (127.0.0.1, [::1], or "localhost") are admitted so the
// in-process examples and CI fixtures can run without TLS. The
// production posture (allowDevLoopback=false) is unchanged from the
// shared https-only rule.
func validateBackchannelLogoutURI(raw string, allowDevLoopback bool) error {
	if raw == "" {
		return nil
	}
	return validateAbsoluteURL("backchannel_logout_uri", raw, urlRules{allowLoopbackHTTP: allowDevLoopback})
}

// isLoopbackHost reports whether host is one of the dev-mode
// loopback identities WithAllowInsecureOutboundForDev(OutboundBackchannel)
// admits over plain http: the textual "localhost", or the IP
// literals 127.0.0.1 and [::1].
func isLoopbackHost(host string) bool {
	host = strings.ToLower(host)
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// validateBackchannelLogoutCoupling rejects session-bound back-channel
// logout registration. The current grant model does not retain a
// client-specific session lineage, so accepting the flag would either
// break the client's contract or leak an unrelated browser-session SID.
// Sub-only back-channel logout remains available through
// backchannel_logout_uri.
func validateBackchannelLogoutCoupling(m ClientMetadata) error {
	if m.BackchannelLogoutSessionRequired {
		return errInvalidClientMetadata(
			"backchannel_logout_session_required is not supported",
		)
	}
	return nil
}

func validateHTTPSAbsoluteURI(field, raw string) error {
	return validateAbsoluteURL(field, raw, urlRules{})
}

// validateRequestURI enforces the same https / absolute / host rules as
// [validateHTTPSAbsoluteURI] but permits a URI fragment, because
// OIDC Core §6.2 explicitly RECOMMENDS using the base64url-encoded
// SHA-256 hash of the request file as the fragment so caches can detect
// content changes.
//
// The userinfo rejection mirrors [validateHTTPSAbsoluteURI]: a URL of
// the shape `https://trusted.example@evil.example/...` parses with
// host=evil.example in Go but reads as host=trusted.example in many
// human / parser passes. The OP fetches request_uri payloads, so the
// audit / SSRF / allowlist boundary refuses parser-confusion URLs
// uniformly across every metadata field that accepts an https URL.
func validateRequestURI(field, raw string) error {
	return validateAbsoluteURL(field, raw, urlRules{allowFragment: true})
}

// urlRules selects the variations of the shared absolute-URL ladder.
type urlRules struct {
	// allowFragment admits a URI fragment.
	allowFragment bool
	// allowLoopbackHTTP admits plain http for loopback hosts and moves the
	// scheme check after the structural checks.
	allowLoopbackHTTP bool
	// anyLoopbackPort admits port 0 on an http loopback URI, for a client
	// whose loopback URIs are matched whatever their port (RFC 8252 §7.3).
	anyLoopbackPort bool
}

// parseMetadataURI applies the rules every URI member shares, whatever its
// scheme: it parses, is absolute, has no fragment unless allowed, and names a
// port a client can connect to. problem is empty on success and otherwise
// completes a sentence that starts with the member name.
//
// The fragment rule looks for the delimiter: a bare trailing "#" is an empty
// fragment that a user agent drops, so the stored value could never be
// matched. A literal "#" elsewhere must arrive percent-encoded.
func parseMetadataURI(raw string, rules urlRules) (u *url.URL, problem string) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "is not a valid URL"
	}
	if !u.IsAbs() {
		return nil, "must be absolute"
	}
	if !rules.allowFragment && strings.Contains(raw, "#") {
		return nil, "must not contain a fragment"
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		anyPort := rules.anyLoopbackPort && u.Scheme == "http" && isLoopbackHost(u.Hostname())
		if err != nil || n == 0 && !anyPort {
			return nil, "must use a port between 1 and 65535"
		}
	}
	return u, ""
}

// validateAbsoluteURL applies the https-only absolute-URL rules, varied by
// rules. An empty raw is accepted.
func validateAbsoluteURL(field, raw string, rules urlRules) error {
	if raw == "" {
		return nil
	}
	u, problem := parseMetadataURI(raw, rules)
	if problem != "" {
		return errInvalidClientMetadata(field + " " + problem)
	}
	if !rules.allowLoopbackHTTP && u.Scheme != "https" {
		return errInvalidClientMetadata(field + " must use https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errInvalidClientMetadata(field + " must include a host")
	}
	if u.User != nil {
		return errInvalidClientMetadata(field + " must not contain userinfo")
	}
	if rules.allowLoopbackHTTP && u.Scheme != "https" && (u.Scheme != "http" || !isLoopbackHost(u.Hostname())) {
		return errInvalidClientMetadata(
			field + " must use https (or http with a loopback host under op.WithAllowInsecureOutboundForDev(op.OutboundBackchannel))",
		)
	}
	return nil
}

func validateJWKSConfiguration(m ClientMetadata, jwePolicy internaljose.JWEPolicy, profile profilePolicy) error {
	if len(m.JWKs) > 0 && m.JWKsURI != "" {
		return errInvalidClientMetadata("jwks and jwks_uri are mutually exclusive")
	}
	var keys []internaljose.JWK
	if len(m.JWKs) > 0 {
		var err error
		keys, err = usableInlineKeys(m.JWKs, !profile.jwksFetched && !profile.jwksKept,
			m.TokenEndpointAuthMethod == string(clientauth.MethodSelfSignedTLSClientAuth))
		if err != nil && !profile.jwksKept {
			return err
		}
	}
	requirements := slices.DeleteFunc(jwksRequirements(m), func(r jwksRequirement) bool {
		return profile.jwksKept && slices.ContainsFunc(profile.keyNeedsKept, r.sameKey)
	})
	if len(requirements) == 0 {
		return nil
	}
	hasInline := len(m.JWKs) > 0
	hasURI := m.JWKsURI != ""
	if hasInline == hasURI {
		if m.TokenEndpointAuthMethod == string(clientauth.MethodPrivateKeyJWT) && len(requirements) == 1 {
			return errInvalidClientMetadata("private_key_jwt requires exactly one of jwks or jwks_uri")
		}
		return errInvalidClientMetadata("client key requirements need exactly one of jwks or jwks_uri")
	}
	if hasURI {
		// jwks_uri is deliberately structural-only at registration time.
		// Fetching it here would turn DCR into an SSRF-capable network
		// operation and would still race the key's later rotation. Runtime
		// clientencjwks / assertion resolution remains fail-closed.
		return nil
	}
	return validateKeyRequirements(keys, requirements, jwePolicy)
}

// validateKeyRequirements checks that every purpose the metadata asks for has
// a key among keys.
func validateKeyRequirements(keys []internaljose.JWK, requirements []jwksRequirement, jwePolicy internaljose.JWEPolicy) error {
	for _, requirement := range requirements {
		if requirement.kind == jwksSigningRequirement && hasSigningKey(keys, requirement.alg) {
			continue
		}
		if requirement.kind == jwksEncryptionRequirement && hasEncryptionKey(keys, requirement.alg, jwePolicy) {
			continue
		}
		return errInvalidClientMetadata("jwks does not contain a usable key for " + requirement.field)
	}
	return nil
}

const (
	jwksSigningRequirement = iota
	jwksEncryptionRequirement
)

type jwksRequirement struct {
	kind  int
	alg   string
	field string
}

// sameKey reports whether the same keys satisfy r and other.
func (r jwksRequirement) sameKey(other jwksRequirement) bool {
	return r.kind == other.kind && r.alg == other.alg
}

func jwksRequirements(m ClientMetadata) []jwksRequirement {
	var out []jwksRequirement
	if m.TokenEndpointAuthMethod == string(clientauth.MethodPrivateKeyJWT) {
		out = append(out, jwksRequirement{
			kind:  jwksSigningRequirement,
			alg:   m.TokenEndpointAuthSigningAlg,
			field: "private_key_jwt",
		})
	}
	if len(m.RequestURIs) > 0 || m.RequestObjectSigningAlg != "" {
		out = append(out, jwksRequirement{
			kind:  jwksSigningRequirement,
			alg:   m.RequestObjectSigningAlg,
			field: "request_object_signing_alg",
		})
	}
	for _, encryption := range []struct {
		field string
		alg   string
	}{
		{field: "id_token_encrypted_response_alg", alg: m.IDTokenEncryptedResponseAlg},
		{field: "userinfo_encrypted_response_alg", alg: m.UserInfoEncryptedResponseAlg},
		{field: "authorization_encrypted_response_alg", alg: m.AuthorizationEncryptedResponseAlg},
		{field: "introspection_encrypted_response_alg", alg: m.IntrospectionEncryptedResponseAlg},
	} {
		if encryption.alg != "" {
			out = append(out, jwksRequirement{
				kind:  jwksEncryptionRequirement,
				alg:   encryption.alg,
				field: encryption.field,
			})
		}
	}
	return dedupeJWKSRequirements(out)
}

func dedupeJWKSRequirements(in []jwksRequirement) []jwksRequirement {
	seen := make(map[string]struct{}, len(in))
	out := make([]jwksRequirement, 0, len(in))
	for _, requirement := range in {
		key := fmt.Sprintf("%d:%s", requirement.kind, requirement.alg)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, requirement)
	}
	return out
}

//nolint:gocognit // Key eligibility combines requested, declared, and inferred algorithm shape checks.
func hasSigningKey(keys []internaljose.JWK, requestedAlg string) bool {
	for _, key := range keys {
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		if requestedAlg != "" && key.Algorithm != "" && key.Algorithm != requestedAlg {
			continue
		}
		alg := requestedAlg
		if alg == "" {
			alg = key.Algorithm
		}
		if alg == "" {
			if fits, _, _, ok := internaljose.KeyShape(key.Key); ok && internaljose.Algorithm(fits).IsAllowed() {
				return true
			}
			continue
		}
		if internaljose.AssertAlgKeyShape(alg, key.Key) == nil {
			return true
		}
	}
	return false
}

func hasEncryptionKey(keys []internaljose.JWK, requestedAlg string, policy internaljose.JWEPolicy) bool {
	alg, ok := internaljose.ParseJWEAlgPolicy(requestedAlg, policy)
	if !ok {
		return false
	}
	for _, key := range keys {
		if key.Use != "" && key.Use != "enc" {
			continue
		}
		if key.Algorithm != "" && key.Algorithm != requestedAlg {
			continue
		}
		if internaljose.AssertJWEAlgKeyShape(alg, key.Key) == nil {
			return true
		}
	}
	return false
}

// signingAlgAllowed reports whether alg is inside the profile's
// client-signing set; an empty set admits every library-supported alg.
func signingAlgAllowed(alg string, allowed []internaljose.Algorithm) bool {
	return len(allowed) == 0 || slices.Contains(allowed, internaljose.Algorithm(alg))
}

// validateRequestObjectEncryption pins the JWE alg/enc the client may
// register against the closed allow-list exposed by [internaljose.ParseJWEAlg]
// / [internaljose.ParseJWEEnc], narrowed by the deployment's policy, so DCR
// cannot admit a value the verifier would later reject as
// [jar.ErrEncryptionAlgNotAllowed].
//
// The policy is the same value that drives inbound decryption, outbound
// recipient selection and the discovery advertisement, so an OP that
// removed an alg cannot be handed a client that registers it: admitting
// the registration would mint a client whose every encrypted exchange
// fails at runtime.
//
// Both alg and enc are required together. OIDC Core §6.1 permits
// registering one half and negotiating the other through the discovery
// list; this OP does not implement that negotiation (the runtime
// encryption path requires both values, see
// internal/clientencjwks.validateAlgEnc), so DCR rejects mixed
// half-pairs at registration time to close the admit/runtime-reject gap.
// Both empty is fine — the client takes the unencrypted (signed-only)
// path.
//
// Unlike the response members, whose key is the client's, this one needs a
// key of the OP's: a non-nil decryptable list is held against alg as well.
func validateRequestObjectEncryption(alg, enc string, policy internaljose.JWEPolicy, decryptable []string) error {
	if err := validateJWEAlgEncPair("request_object_encryption_alg", "request_object_encryption_enc", alg, enc, policy); err != nil {
		return err
	}
	if alg != "" && decryptable != nil && !slices.Contains(decryptable, alg) {
		return errInvalidClientMetadata("request_object_encryption_alg " + httpx.EchoValue(alg) + " is not supported: the OP holds no key to decrypt it with")
	}
	return nil
}

// validateIDTokenResponseEncryption pins the JWE alg/enc the client may
// register for issued ID tokens (OIDC Core 1.0 §10.2). Same allow-list,
// policy narrowing and both-or-neither rule as
// [validateRequestObjectEncryption].
func validateIDTokenResponseEncryption(alg, enc string, policy internaljose.JWEPolicy) error {
	return validateJWEAlgEncPair("id_token_encrypted_response_alg", "id_token_encrypted_response_enc", alg, enc, policy)
}

// validateUserInfoResponseEncryption pins the JWE alg/enc the client may
// register for /userinfo responses (OIDC Core 1.0 §5.3). Same allow-list,
// policy narrowing and both-or-neither rule as
// [validateRequestObjectEncryption].
func validateUserInfoResponseEncryption(alg, enc string, policy internaljose.JWEPolicy) error {
	return validateJWEAlgEncPair("userinfo_encrypted_response_alg", "userinfo_encrypted_response_enc", alg, enc, policy)
}

// validateAuthorizationResponseEncryption pins the JWE alg/enc the
// client may register for JARM authorization responses. Same allow-list,
// policy narrowing and both-or-neither rule as
// [validateRequestObjectEncryption].
func validateAuthorizationResponseEncryption(alg, enc string, policy internaljose.JWEPolicy) error {
	return validateJWEAlgEncPair(
		"authorization_encrypted_response_alg", "authorization_encrypted_response_enc", alg, enc, policy,
	)
}

// validateIntrospectionResponseEncryption pins the JWE alg/enc the
// client may register for JWT introspection responses (RFC 7662 + draft
// JWT Response for OAuth Token Introspection). Same allow-list, policy
// narrowing and both-or-neither rule as
// [validateRequestObjectEncryption].
func validateIntrospectionResponseEncryption(alg, enc string, policy internaljose.JWEPolicy) error {
	return validateJWEAlgEncPair(
		"introspection_encrypted_response_alg", "introspection_encrypted_response_enc", alg, enc, policy,
	)
}

// validateJWEAlgEncPair is the shared allow-list check the encryption
// validators share. The (algField, encField) names are the wire field
// labels used in the error description so failures point the embedder
// at the offending metadata key.
//
// The allow-list is sourced verbatim from [internaljose.ParseJWEAlgPolicy] /
// [internaljose.ParseJWEEncPolicy] so the registration validator and the JWE
// verifier cannot drift; adding a new alg/enc requires editing
// internal/jose/jweparam.go only. RSA1_5, dir, A*KW, A*GCMKW and
// `none` are deliberately excluded from the JOSE allow-list and are
// therefore rejected here without any local mention. A value the
// deployment removed through policy is rejected with the same wording
// as one the library never shipped, so a registration attempt cannot
// be used to enumerate the operator's configuration.
//
// Both alg and enc must be set together. OIDC Core §6.1 permits a
// client to commit to one half and let the OP negotiate the other from
// the discovery list, but this OP does not implement that negotiation
// — the runtime check at
// internal/clientencjwks.validateAlgEnc requires both fields, so
// admitting a half-pair would surface as a runtime failure on the
// first encrypted response. Rejecting the mismatch at DCR time closes
// that admit/runtime-reject gap. Both empty is permitted: the client
// takes the unencrypted (signed-only) path.
func validateJWEAlgEncPair(algField, encField, alg, enc string, policy internaljose.JWEPolicy) error {
	if (alg == "") != (enc == "") {
		return errInvalidClientMetadata(algField + " and " + encField +
			" must be set together (RFC 7591 / OIDC Core section 6.1)")
	}
	if alg != "" {
		if _, ok := internaljose.ParseJWEAlgPolicy(alg, policy); !ok {
			return errInvalidClientMetadata(algField + " " + httpx.EchoValue(alg) + " is not supported")
		}
	}
	if enc != "" {
		if _, ok := internaljose.ParseJWEEncPolicy(enc, policy); !ok {
			return errInvalidClientMetadata(encField + " " + httpx.EchoValue(enc) + " is not supported")
		}
	}
	return nil
}

// validatePairwiseMetadata refuses a pairwise client whose sector would rest
// on a host it has not proven: without sector_identifier_uri every redirect
// URI must be https and all must share one host (OIDC Core 1.0 §8.1). The
// refusal of a static seed also names the seed's field.
func validatePairwiseMetadata(m ClientMetadata, static bool) error {
	if m.SubjectType != store.SubjectModePairwise {
		return nil
	}
	err := sector.Proven(m.SectorIdentifierURI, m.RedirectURIs)
	needs := "subject_type pairwise requires sector_identifier_uri"
	if static {
		needs += " (SectorIdentifierURI of the seed)"
	}
	switch {
	case errors.Is(err, sector.ErrRedirectHostsDiffer):
		return errInvalidClientMetadata(needs + " when redirect_uris span multiple hosts")
	case errors.Is(err, sector.ErrRedirectNotHTTPS):
		return errInvalidClientMetadata(needs + " when a redirect_uri is not https")
	case err != nil:
		return errInvalidClientMetadata(needs + " when there is no redirect_uri")
	}
	return nil
}

// keepsPairwiseSector reports whether an update carries the members the
// pairwise sector rests on as stored, redirect_uris in any order. A client
// admitted before a rule existed can then still rotate its keys.
func keepsPairwiseSector(existing *store.Client, m ClientMetadata) bool {
	return m.SubjectType == existing.SubjectType &&
		m.SectorIdentifierURI == existing.SectorIdentifierURI &&
		sameStringSet(m.RedirectURIs, existing.RedirectURIs)
}

// keepsJWKS reports whether an update carries the stored jwks. The two are
// compared as JSON, because a store or a client may reformat the document.
func keepsJWKS(existing *store.Client, m ClientMetadata) bool {
	if len(m.JWKs) == 0 || len(existing.JWKs) == 0 {
		return false
	}
	var stored, sent any
	return json.Unmarshal(existing.JWKs, &stored) == nil &&
		json.Unmarshal(m.JWKs, &sent) == nil &&
		reflect.DeepEqual(stored, sent)
}

func sameStringSet(a, b []string) bool {
	within := func(xs, ys []string) bool {
		return !slices.ContainsFunc(xs, func(x string) bool { return !slices.Contains(ys, x) })
	}
	return within(a, b) && within(b, a)
}

// validateSubjectUnchanged refuses an update that would give the client's
// users other subjects: the refreshed ID Token must keep the original sub
// (OIDC Core 1.0 §12.2), and the relying party keys accounts on it. A stored
// client no sector can be derived for has no subjects yet and may gain one.
func validateSubjectUnchanged(existing *store.Client, m ClientMetadata) error {
	was := cmp.Or(existing.SubjectType, defaultSubjectType)
	if was == store.SubjectModePairwise {
		before, err := sector.Of(existing.SectorIdentifierURI, existing.RedirectURIs)
		switch {
		case errors.Is(err, sector.ErrNoRedirectHost), errors.Is(err, sector.ErrRedirectHostsDiffer):
			return nil
		case err != nil:
			return err
		}
		after, err := sector.Of(m.SectorIdentifierURI, m.RedirectURIs)
		if m.SubjectType == was && (err != nil || after != before) {
			return errInvalidClientMetadata("the pairwise sector (the host of sector_identifier_uri, or else of redirect_uris) is immutable; register a new client")
		}
	}
	if m.SubjectType != was {
		return errInvalidClientMetadata("subject_type is immutable; register a new client")
	}
	return nil
}

// validationError is the structural-validator's error sentinel. It
// carries the wire code and description the HTTP layer copies into the
// RFC 7591 §3.2.2 envelope.
type validationError struct {
	code        string
	description string
}

// Error implements error. The string is wire-stable so test snapshots
// can pin the message; the description is operator-facing.
func (e *validationError) Error() string {
	return e.code + ": " + e.description
}

// ErrorCode returns the RFC 7591 wire code, the value audit records carry
// as error_code.
func (e *validationError) ErrorCode() string {
	return e.code
}

// errInvalidClientMetadata constructs a validationError with the
// "invalid_client_metadata" wire code (RFC 7591 §3.2.2).
func errInvalidClientMetadata(desc string) error {
	return &validationError{code: codeInvalidClientMetadata, description: desc}
}

// errInvalidRedirectURI constructs a validationError with the
// "invalid_redirect_uri" wire code (RFC 7591 §3.2.2).
func errInvalidRedirectURI(desc string) error {
	return &validationError{code: codeInvalidRedirectURI, description: desc}
}

// asValidationError reports whether err is a [*validationError] and,
// if so, returns its (code, description) pair. Callers branch on the
// boolean to decide whether the error came from structural validation
// (deterministic mapping) or from a [Deps.ValidateMetadata] hook (uses
// the shared invalid_client_metadata code).
func asValidationError(err error) (*validationError, bool) {
	var ve *validationError
	if errors.As(err, &ve) {
		return ve, true
	}
	return nil, false
}
