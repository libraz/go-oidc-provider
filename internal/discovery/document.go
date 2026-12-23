package discovery

import "encoding/json"

// Document is the JSON shape of the OpenID Connect Discovery 1.0 metadata
// response. Field names match the spec; optional members carry omitempty
// so deployments that disable a feature do not advertise dead endpoints.
//
// Adding fields is allowed in any minor release because the wire shape is
// dictated by the spec; removing fields requires a deprecation cycle.
type Document struct {
	// Issuer is the OP's canonical identifier (Discovery §3, "issuer").
	Issuer string `json:"issuer"`

	// AuthorizationEndpoint is the absolute URL of the authorization
	// endpoint. RFC 8414 §2 makes the member REQUIRED "unless no grant
	// types are supported that use the authorization endpoint", so it is
	// omitted for an OP whose grant set never mounts /authorize.
	AuthorizationEndpoint string `json:"authorization_endpoint,omitempty"`

	// TokenEndpoint is the absolute URL of the token endpoint.
	TokenEndpoint string `json:"token_endpoint"`

	// UserInfoEndpoint is the absolute URL of the UserInfo endpoint.
	UserInfoEndpoint string `json:"userinfo_endpoint,omitempty"`

	// JWKSURI is the absolute URL of the JWK Set the OP publishes.
	JWKSURI string `json:"jwks_uri"`

	// EndSessionEndpoint is the absolute URL of the RP-Initiated Logout
	// endpoint per OpenID Connect RP-Initiated Logout 1.0 §2. The
	// endpoint exists only for an OP that also mounts /authorize, so the
	// member is omitted for a machine-to-machine grant set.
	EndSessionEndpoint string `json:"end_session_endpoint,omitempty"`

	// BackchannelLogoutSupported reports whether the OP implements
	// OpenID Connect Back-Channel Logout 1.0 §2 — i.e. POSTs a Logout
	// Token to clients that registered a backchannel_logout_uri when
	// their session terminates. Logout Tokens originate from a session
	// teardown, which only an OP with the authorization endpoint mounted
	// can perform; the member is therefore omitted (false) for a
	// machine-to-machine grant set and true otherwise.
	BackchannelLogoutSupported bool `json:"backchannel_logout_supported,omitempty"`

	// BackchannelLogoutSessionSupported reports whether the Logout
	// Tokens the OP issues carry the "sid" claim (OpenID Connect
	// Back-Channel Logout 1.0 §2.4). The current grant model does not
	// retain a client-specific session lineage, so the OP explicitly
	// advertises false and emits sub-only Logout Tokens. The field is
	// not omitted: RPs should not have to infer the capability from a
	// missing member.
	BackchannelLogoutSessionSupported bool `json:"backchannel_logout_session_supported"`

	// IntrospectionEndpoint is the absolute URL of the RFC 7662 token
	// introspection endpoint. Only emitted when the feature is enabled.
	IntrospectionEndpoint string `json:"introspection_endpoint,omitempty"`

	// IntrospectionEndpointAuthMethodsSupported lists the client
	// authentication methods accepted at the introspection endpoint.
	// RFC 8414 §2 advertises the field separately from the token
	// endpoint's so deployments may, in principle, accept different
	// methods at each. v1.0 advertises the token endpoint's list minus
	// "none" (public clients cannot introspect; the introspection
	// handler reuses the same authentication machinery) and only emits
	// the field when the Introspect feature is enabled.
	IntrospectionEndpointAuthMethodsSupported []string `json:"introspection_endpoint_auth_methods_supported,omitempty"`

	// IntrospectionEndpointAuthSigningAlgValuesSupported lists the JWS
	// alg values accepted on a client_assertion at the introspection
	// endpoint. RFC 8414 §2 requires it whenever
	// IntrospectionEndpointAuthMethodsSupported names private_key_jwt.
	IntrospectionEndpointAuthSigningAlgValuesSupported []string `json:"introspection_endpoint_auth_signing_alg_values_supported,omitempty"`

	// RevocationEndpoint is the absolute URL of the RFC 7009 token
	// revocation endpoint. Only emitted when the feature is enabled.
	RevocationEndpoint string `json:"revocation_endpoint,omitempty"`

	// RevocationEndpointAuthMethodsSupported lists the client
	// authentication methods accepted at the revocation endpoint.
	// RFC 8414 §2 advertises the field separately from the token
	// endpoint's so deployments may, in principle, accept different
	// methods at each. v1.0 mirrors the token endpoint's list (the
	// revocation handler reuses the same authentication machinery)
	// and only emits the field when the Revoke feature is enabled.
	RevocationEndpointAuthMethodsSupported []string `json:"revocation_endpoint_auth_methods_supported,omitempty"`

	// RevocationEndpointAuthSigningAlgValuesSupported lists the JWS alg
	// values accepted on a client_assertion at the revocation endpoint.
	// RFC 8414 §2 requires it whenever
	// RevocationEndpointAuthMethodsSupported names private_key_jwt.
	RevocationEndpointAuthSigningAlgValuesSupported []string `json:"revocation_endpoint_auth_signing_alg_values_supported,omitempty"`

	// PushedAuthorizationRequestEndpoint is the absolute URL of the
	// RFC 9126 PAR endpoint. Only emitted when the feature is enabled.
	PushedAuthorizationRequestEndpoint string `json:"pushed_authorization_request_endpoint,omitempty"`

	// RegistrationEndpoint is the absolute URL of the RFC 7591 Dynamic
	// Client Registration endpoint. Only emitted when the
	// DynamicRegistration feature is enabled and the OP has the
	// authorization_code grant every registered client needs.
	RegistrationEndpoint string `json:"registration_endpoint,omitempty"`

	// GrantManagementEndpoint is the absolute URL of the OAuth 2.0
	// Grant Management draft endpoint. Only emitted when the feature is
	// enabled via [op.WithGrantManagement].
	GrantManagementEndpoint string `json:"grant_management_endpoint,omitempty"`

	// GrantManagementActionsSupported lists the grant_management_action
	// values the OP accepts: "query" and "revoke" alone without an
	// authorization endpoint. Only emitted when the feature is enabled.
	GrantManagementActionsSupported []string `json:"grant_management_actions_supported,omitempty"`

	// GrantManagementActionRequired advertises whether an authorization
	// request MUST carry grant_management_action. Only emitted (as true)
	// when the feature is enabled and the OP requires the action.
	GrantManagementActionRequired bool `json:"grant_management_action_required,omitempty"`

	// RegistrationEndpointAuthMethodsSupported lists the authentication
	// methods accepted at the registration endpoint. v1.0 advertises
	// "initial_access_token" only. Empty when the feature is disabled.
	RegistrationEndpointAuthMethodsSupported []string `json:"registration_endpoint_auth_methods_supported,omitempty"`

	// ClientIDMetadataDocumentSupported reports that the OP resolves an
	// HTTPS client_id by fetching its client ID metadata document
	// (draft-ietf-oauth-client-id-metadata-document). Omitted when the
	// support is off.
	ClientIDMetadataDocumentSupported bool `json:"client_id_metadata_document_supported,omitempty"`

	// DeviceAuthorizationEndpoint is the absolute URL of the RFC 8628
	// §3.1 device-authorization endpoint. Only emitted when the OP is
	// configured to accept the device_code grant
	// (urn:ietf:params:oauth:grant-type:device_code).
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint,omitempty"`

	// BackchannelAuthenticationEndpoint is the absolute URL of the
	// CIBA Core 1.0 §7 backchannel-authentication endpoint
	// (/bc-authorize). Only emitted when the OP is configured to
	// accept the CIBA grant (urn:openid:params:grant-type:ciba).
	BackchannelAuthenticationEndpoint string `json:"backchannel_authentication_endpoint,omitempty"`

	// BackchannelTokenDeliveryModesSupported lists the CIBA Core 1.0
	// §4 token delivery modes the OP supports. The OP ships poll mode
	// only; the field is emitted only when the CIBA grant is
	// configured. Values are "poll", "ping", or "push"; this OP
	// advertises ["poll"] exclusively.
	BackchannelTokenDeliveryModesSupported []string `json:"backchannel_token_delivery_modes_supported,omitempty"`

	// BackchannelUserCodeParameterSupported reports whether the OP
	// honours the CIBA Core 1.0 §7.1 "user_code" parameter on
	// /bc-authorize. The library has no OP-managed user-code registry
	// to validate against, so the value is false and the endpoint
	// refuses a non-empty user_code with invalid_request rather than
	// storing a value nothing downstream would enforce. The field is
	// emitted only when the CIBA grant is configured.
	BackchannelUserCodeParameterSupported bool `json:"backchannel_user_code_parameter_supported,omitempty"`

	// BackchannelAuthenticationRequestSigningAlgValuesSupported lists
	// the JWS alg values the OP accepts when a client signs the CIBA
	// authentication request itself (CIBA Core 1.0 §7.1.1). The field
	// is emitted only when the CIBA grant AND the JAR feature are
	// both configured; the list mirrors the project-wide JAR allow-
	// list so a single rotation of the alg posture flows to both
	// surfaces.
	BackchannelAuthenticationRequestSigningAlgValuesSupported []string `json:"backchannel_authentication_request_signing_alg_values_supported,omitempty"`

	// ResponseTypesSupported lists the response_type values the OP
	// accepts: "code" only (no implicit / hybrid), and the empty list
	// when the grant set mounts no authorization endpoint. RFC 8414 §2
	// marks the member REQUIRED unconditionally, so it is always
	// present on the wire.
	ResponseTypesSupported []string `json:"response_types_supported"`

	// GrantTypesSupported lists the grant_type values the token endpoint
	// accepts.
	GrantTypesSupported []string `json:"grant_types_supported"`

	// SubjectTypesSupported lists the subject_type values the OP can
	// produce. The slice always contains "public"; "pairwise" is
	// appended when the OP is configured with op.WithPairwiseSubject
	// or a custom op.WithSubjectGenerator that emits pairwise subs.
	SubjectTypesSupported []string `json:"subject_types_supported"`

	// PromptValuesSupported lists the prompt values the authorization
	// endpoint accepts (OIDC Core 1.0 §3.1.2.1; Initiating User
	// Registration 1.0 §4.2 asks an OP that defines the member to
	// enumerate every value). "none", "login", "consent" and
	// "select_account" are always present; "create" is appended when the
	// OP is configured with a registration flow.
	PromptValuesSupported []string `json:"prompt_values_supported,omitempty"`

	// IDTokenSigningAlgValuesSupported lists the alg values the OP uses
	// to sign ID tokens: the single issuing alg ("ES256" by default).
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`

	// UserInfoSigningAlgValuesSupported lists the JWS alg values the OP
	// uses when serving the JWT-shape UserInfo response (OIDC Core 1.0
	// §5.3.2 / OIDC Discovery 1.0 §3 "userinfo_signing_alg_values_supported").
	// The value mirrors the ID-token signing posture since
	// the signing key is shared. Emitted with userinfo_endpoint: clients
	// opt in by setting Accept: application/jwt on the userinfo request.
	UserInfoSigningAlgValuesSupported []string `json:"userinfo_signing_alg_values_supported,omitempty"`

	// ScopesSupported lists the scope values the OP advertises in
	// discovery. The op layer assembles the list from the OpenID
	// Connect Core 1.0 §5.4 standard scopes plus every embedder-
	// registered scope whose Public flag is true; non-public scopes
	// are intentionally absent from the wire.
	ScopesSupported []string `json:"scopes_supported"`

	// CodeChallengeMethodsSupported lists the PKCE methods the OP
	// accepts at /authorize: "S256" only. Omitted without that endpoint.
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported,omitempty"`

	// TokenEndpointAuthMethodsSupported lists the client authentication
	// methods accepted at /token.
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`

	// RequestParameterSupported reports whether the OP accepts the
	// "request" parameter (JAR). It is false unless the JAR feature is
	// enabled.
	RequestParameterSupported bool `json:"request_parameter_supported"`

	// RequestURIParameterSupported reports whether the OP accepts
	// "request_uri" (JAR). It is false unless JAR is enabled and the
	// authorization endpoint is mounted.
	RequestURIParameterSupported bool `json:"request_uri_parameter_supported"`

	// RequireRequestURIRegistration reports whether the OP requires
	// every "request_uri" value to appear in the client's preregistered
	// allowlist. The library enforces this unconditionally when JAR is
	// enabled (FAPI 2.0 Message Signing posture); the field is true
	// only when JAR is on so RPs can plan accordingly.
	RequireRequestURIRegistration bool `json:"require_request_uri_registration,omitempty"`

	// RequireSignedRequestObject reports whether every authorization
	// request must carry a signed request object (RFC 9101 §10.5).
	RequireSignedRequestObject bool `json:"require_signed_request_object,omitempty"`

	// RequestObjectSigningAlgValuesSupported lists the JWS alg values
	// the OP accepts on a JAR request object (RFC 9101 §10.1). Only
	// emitted when the JAR feature is enabled; the list mirrors the
	// project-wide allow-list.
	RequestObjectSigningAlgValuesSupported []string `json:"request_object_signing_alg_values_supported,omitempty"`

	// RequirePushedAuthorizationRequests reports whether the OP requires
	// /par for every authorization request (FAPI 2.0 mandates it).
	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests,omitempty"`

	// DPoPSigningAlgValuesSupported lists the JWS alg values the
	// OP accepts on the "DPoP" header (RFC 9449 §5.1). Only emitted
	// when the DPoP feature is enabled.
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported,omitempty"`

	// TLSClientCertificateBoundAccessTokens reports whether the OP
	// issues RFC 8705 certificate-bound access tokens. The field is
	// false (and omitted from the wire) unless the MTLS feature is
	// enabled; clients consult it to decide whether to present a
	// client certificate at /token.
	TLSClientCertificateBoundAccessTokens bool `json:"tls_client_certificate_bound_access_tokens,omitempty"`

	// MTLSEndpointAliases publishes the alternative URLs at which
	// the OP serves its mTLS-required endpoints (RFC 8705 §5). Only
	// emitted when the MTLS feature is enabled AND the embedder
	// supplied a non-empty alias map through op.WithDiscoveryMetadata.
	// A deployment that fronts a single hostname keeps this absent —
	// the canonical *_endpoint values are already reachable over
	// mTLS — and embedders that need the field publish it explicitly
	// to declare the alternative host topology.
	MTLSEndpointAliases map[string]string `json:"mtls_endpoint_aliases,omitempty"`

	// ResponseModesSupported lists the response_mode values the OP
	// accepts at /authorize, and is omitted without that endpoint. The
	// baseline ["query", "form_post"] is published rather than left to
	// the spec's implicit defaults. Enabling JARM appends the "query.jwt",
	// "fragment.jwt", "form_post.jwt" and "jwt" variants.
	ResponseModesSupported []string `json:"response_modes_supported,omitempty"`

	// AuthorizationSigningAlgValuesSupported lists the alg values the
	// OP uses when signing JARM responses: the single issuing alg.
	// Emitted only when the JARM feature is enabled.
	AuthorizationSigningAlgValuesSupported []string `json:"authorization_signing_alg_values_supported,omitempty"`

	// IntrospectionSigningAlgValuesSupported lists the JWS alg values
	// the OP signs JWT-formatted introspection responses with
	// (RFC 9701 §6): the single issuing alg. Emitted only when the
	// Introspect feature is enabled because the field is meaningless
	// without a /introspect endpoint.
	IntrospectionSigningAlgValuesSupported []string `json:"introspection_signing_alg_values_supported,omitempty"`

	// TokenEndpointAuthSigningAlgValuesSupported lists the JWS alg
	// values the OP accepts on a "client_assertion" JWT
	// (RFC 7521 + RFC 7523 + OIDC Core 1.0 §9). The field is meaningful
	// only when the OP advertises an assertion-bearing auth method
	// (private_key_jwt or client_secret_jwt); it is omitted otherwise.
	// FAPI 2.0 §5.4 requires the field to be present and its values to
	// reflect the alg allowlist actually enforced at /token.
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`

	// AuthorizationResponseIssParameterSupported reports whether the
	// OP returns the RFC 9207 "iss" parameter on authorization
	// responses. Defensive against mix-up attacks; FAPI 2.0 §5.3.2.2
	// mandates it. The library always emits "iss", so the field is true
	// whenever the OP has an authorization endpoint.
	AuthorizationResponseIssParameterSupported bool `json:"authorization_response_iss_parameter_supported,omitempty"`

	// IDTokenEncryptionAlgValuesSupported lists the JWE alg values
	// the OP can use to encrypt id_tokens for clients whose metadata
	// requests encryption (OIDC Discovery 1.0 §3
	// "id_token_encryption_alg_values_supported"). The recipient key
	// comes from the client's own JWKS, so the field is emitted
	// whenever the OP negotiates JWE at all — op.WithEncryptionKeyset
	// is not required — and has a grant that issues ID tokens.
	IDTokenEncryptionAlgValuesSupported []string `json:"id_token_encryption_alg_values_supported,omitempty"`

	// IDTokenEncryptionEncValuesSupported lists the JWE enc values
	// the OP can use to encrypt id_tokens (OIDC Discovery 1.0 §3
	// "id_token_encryption_enc_values_supported"). Same emission rule
	// as IDTokenEncryptionAlgValuesSupported.
	IDTokenEncryptionEncValuesSupported []string `json:"id_token_encryption_enc_values_supported,omitempty"`

	// UserInfoEncryptionAlgValuesSupported lists the JWE alg values
	// the OP can use to encrypt UserInfo responses (OIDC Discovery
	// 1.0 §3 "userinfo_encryption_alg_values_supported"). Same
	// emission rule as IDTokenEncryptionAlgValuesSupported.
	UserInfoEncryptionAlgValuesSupported []string `json:"userinfo_encryption_alg_values_supported,omitempty"`

	// UserInfoEncryptionEncValuesSupported lists the JWE enc values
	// the OP can use to encrypt UserInfo responses (OIDC Discovery
	// 1.0 §3 "userinfo_encryption_enc_values_supported"). Same
	// emission rule as IDTokenEncryptionAlgValuesSupported.
	UserInfoEncryptionEncValuesSupported []string `json:"userinfo_encryption_enc_values_supported,omitempty"`

	// RequestObjectEncryptionAlgValuesSupported lists the JWE alg
	// values the OP accepts on a JAR request object (OIDC Discovery
	// 1.0 §3 "request_object_encryption_alg_values_supported", RFC
	// 9101 §10.1). This is the one inbound direction: the ciphertext
	// is addressed to the OP's own key, so the field is emitted only
	// when op.WithEncryptionKeyset has been supplied AND the JAR
	// feature is enabled.
	RequestObjectEncryptionAlgValuesSupported []string `json:"request_object_encryption_alg_values_supported,omitempty"`

	// RequestObjectEncryptionEncValuesSupported lists the JWE enc
	// values the OP accepts on a JAR request object (OIDC Discovery
	// 1.0 §3 "request_object_encryption_enc_values_supported").
	// Emitted only when op.WithEncryptionKeyset has been supplied
	// AND the JAR feature is enabled.
	RequestObjectEncryptionEncValuesSupported []string `json:"request_object_encryption_enc_values_supported,omitempty"`

	// AuthorizationEncryptionAlgValuesSupported lists the JWE alg
	// values the OP can use to encrypt JARM responses (OAuth 2.0
	// JARM §10.1 "authorization_encryption_alg_values_supported").
	// Emitted whenever the OP negotiates JWE AND the JARM feature is
	// enabled; op.WithEncryptionKeyset is not required.
	AuthorizationEncryptionAlgValuesSupported []string `json:"authorization_encryption_alg_values_supported,omitempty"`

	// AuthorizationEncryptionEncValuesSupported lists the JWE enc
	// values the OP can use to encrypt JARM responses. Same emission
	// rule as AuthorizationEncryptionAlgValuesSupported.
	AuthorizationEncryptionEncValuesSupported []string `json:"authorization_encryption_enc_values_supported,omitempty"`

	// IntrospectionEncryptionAlgValuesSupported lists the JWE alg
	// values the OP can use to encrypt JWT-formatted introspection
	// responses (RFC 9701 §6 + OIDC Discovery 1.0 §3 by analogy with
	// id_token / userinfo). Emitted whenever the OP negotiates JWE
	// AND the Introspect feature is enabled; op.WithEncryptionKeyset
	// is not required.
	IntrospectionEncryptionAlgValuesSupported []string `json:"introspection_encryption_alg_values_supported,omitempty"`

	// IntrospectionEncryptionEncValuesSupported lists the JWE enc
	// values the OP can use to encrypt introspection responses. Same
	// emission rule as IntrospectionEncryptionAlgValuesSupported.
	IntrospectionEncryptionEncValuesSupported []string `json:"introspection_encryption_enc_values_supported,omitempty"`

	// ClaimsParameterSupported reports whether the OP honours the
	// OIDC Core 1.0 §5.5 "claims" request parameter — i.e. parses the
	// payload, persists it on the originating grant, and projects the
	// requested claims onto the id_token / userinfo responses. The
	// library defaults to true because the parser is always wired;
	// embedders that prefer to ignore the parameter can
	// opt out via op.WithClaimsParameterDisabled(), which sets
	// this field to false and routes incoming requests around the
	// parser.
	ClaimsParameterSupported bool `json:"claims_parameter_supported,omitempty"`

	// ClaimsSupported lists the claim names the OP can emit on
	// id_token / userinfo responses. OIDC Discovery 1.0 §3 lists this
	// field as RECOMMENDED but allows the OP to omit it when the OP
	// does not pre-enumerate its claim universe; the library leaves
	// it unset by default because the surface depends on the
	// configured user store. Embedders publish the closed list via
	// op.WithClaimsSupported(...).
	ClaimsSupported []string `json:"claims_supported,omitempty"`

	// ACRValuesSupported lists the Authentication Context Class
	// Reference values the OP advertises (OIDC Discovery 1.0 §3,
	// "acr_values_supported", OPTIONAL). The values come from the
	// OP's local trust framework or federation profile (RFC 8176
	// authentication-method references, NIST SP 800-63 step-up
	// labels, custom URNs); the library leaves the field unset by
	// default. Embedders publish the closed list via
	// op.WithACRValuesSupported(...).
	ACRValuesSupported []string `json:"acr_values_supported,omitempty"`

	// AuthorizationDetailsTypesSupported lists the RFC 9396 §10
	// authorization_details "type" values the OP accepts. Populated
	// only when [op.WithAuthorizationDetailTypes] registered any types
	// (RFC 9396); empty otherwise so the field is omitted.
	AuthorizationDetailsTypesSupported []string `json:"authorization_details_types_supported,omitempty"`

	// AuthorizationGrantProfilesSupported lists the authorization grant
	// profiles the token endpoint redeems
	// (draft-ietf-oauth-identity-assertion-authz-grant). Populated only
	// when at least one ID-JAG issuer is trusted; the issuers themselves
	// are never published.
	AuthorizationGrantProfilesSupported []string `json:"authorization_grant_profiles_supported,omitempty"`

	// IdentityChainingRequestedTokenTypesSupported lists the
	// requested_token_type values token exchange issues for identity
	// chaining. Populated only when ID-JAG issuance is configured.
	IdentityChainingRequestedTokenTypesSupported []string `json:"identity_chaining_requested_token_types_supported,omitempty"`

	// ServiceDocumentation is the URL of a human-readable page that
	// documents the OP for developers. RFC 8414 §2 lists the field as
	// RECOMMENDED. The library does not own the URL; the embedder
	// supplies it through op.WithDiscoveryMetadata.
	ServiceDocumentation string `json:"service_documentation,omitempty"`

	// OPPolicyURI is the URL of the OP's privacy policy page.
	// OpenID Connect Discovery 1.0 §3 / RFC 8414 §2 list the field
	// as RECOMMENDED. Embedder-supplied via op.WithDiscoveryMetadata.
	OPPolicyURI string `json:"op_policy_uri,omitempty"`

	// OPTermsOfServiceURI is the URL of the OP's terms-of-service
	// page. OpenID Connect Discovery 1.0 §3 / RFC 8414 §2 list the
	// field as RECOMMENDED. Embedder-supplied via
	// op.WithDiscoveryMetadata.
	OPTermsOfServiceURI string `json:"op_tos_uri,omitempty"`

	// UILocalesSupported lists the BCP 47 language tags the OP's
	// human-facing UI supports. OpenID Connect Discovery 1.0 §3 /
	// RFC 8414 §2 list the field as OPTIONAL. Embedder-supplied via
	// op.WithDiscoveryMetadata.
	UILocalesSupported []string `json:"ui_locales_supported,omitempty"`

	// Extra carries embedder-supplied passthrough fields that are not
	// otherwise modelled on Document. The map is merged into the wire
	// output at the top level by Document.MarshalJSON; keys that
	// collide with an OP-controlled field are rejected at OP build
	// time (see op.WithDiscoveryMetadata). The field is internal to
	// the discovery package and never appears under its own JSON tag.
	Extra map[string]any `json:"-"`
}

// MarshalJSON serialises the discovery [Document] and merges any
// embedder-supplied [Document.Extra] entries at the top level of the
// JSON object. The merge runs at marshal time so the on-the-wire shape
// is the union of OP-controlled fields and embedder passthrough; the
// override-deny check that prevents Extra from clobbering OP-controlled
// fields runs earlier (op.WithDiscoveryMetadata) so a collision surfaces
// at op.New, not on first /.well-known fetch.
func (d Document) MarshalJSON() ([]byte, error) {
	type alias Document
	core, err := json.Marshal(alias(d))
	if err != nil {
		return nil, err
	}
	if len(d.Extra) == 0 {
		return core, nil
	}
	// Decode the core into a generic map so we can merge passthrough
	// keys without re-implementing the struct's omitempty handling.
	var merged map[string]any
	if err := json.Unmarshal(core, &merged); err != nil {
		return nil, err
	}
	if merged == nil {
		merged = make(map[string]any, len(d.Extra))
	}
	for k, v := range d.Extra {
		merged[k] = v
	}
	return json.Marshal(merged)
}
