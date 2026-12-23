package registrationendpoint

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"unicode/utf8"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/clone"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/op/store"
)

// ClientMetadata is the internal-package mirror of op.ClientMetadata.
// internal/* must not import op/, so the type is declared
// here and the op layer converts between the two through a thin shim.
// Field documentation lives on the public op.ClientMetadata; this type
// intentionally carries the same shape so the conversion remains a
// field-for-field copy.
type ClientMetadata struct {
	RedirectURIs                      []string
	GrantTypes                        []string
	ResponseTypes                     []string
	Scope                             string
	TokenEndpointAuthMethod           string
	TokenEndpointAuthSigningAlg       string
	TLSClientAuthSubjectDN            string
	TLSClientAuthSANDNS               string
	TLSClientAuthSANURI               string
	TLSClientAuthSANIP                string
	TLSClientAuthSANEmail             string
	ApplicationType                   string
	SubjectType                       string
	IDTokenSignedResponseAlg          string
	SectorIdentifierURI               string
	ClientName                        string
	ClientURI                         string
	LogoURI                           string
	PolicyURI                         string
	TosURI                            string
	JWKsURI                           string
	JWKs                              json.RawMessage
	Contacts                          []string
	DefaultMaxAge                     *int64
	RequireAuthTime                   bool
	DefaultACRValues                  []string
	InitiateLoginURI                  string
	RequestURIs                       []string
	RequestObjectSigningAlg           string
	RequestObjectEncryptionAlg        string
	RequestObjectEncryptionEnc        string
	IDTokenEncryptedResponseAlg       string
	IDTokenEncryptedResponseEnc       string
	UserInfoEncryptedResponseAlg      string
	UserInfoEncryptedResponseEnc      string
	AuthorizationEncryptedResponseAlg string
	AuthorizationEncryptedResponseEnc string
	IntrospectionEncryptedResponseAlg string
	IntrospectionEncryptedResponseEnc string
	IntrospectionSignedResponseAlg    string
	UserInfoSignedResponseAlg         string
	PostLogoutRedirectURIs            []string
	BackchannelLogoutURI              string
	BackchannelLogoutSessionRequired  bool
}

// metadataWire is the JSON shape RFC 7591 §2 / OIDC Dynamic Client
// Registration 1.0 §2 expect on the wire. The struct is unexported
// because callers consume the parsed [ClientMetadata] only; the wire
// shape is an implementation detail.
type metadataWire struct {
	RedirectURIs                      []string        `json:"redirect_uris,omitempty"`
	GrantTypes                        []string        `json:"grant_types,omitempty"`
	ResponseTypes                     []string        `json:"response_types,omitempty"`
	Scope                             string          `json:"scope,omitempty"`
	TokenEndpointAuthMethod           string          `json:"token_endpoint_auth_method,omitempty"`
	TokenEndpointAuthSigningAlg       string          `json:"token_endpoint_auth_signing_alg,omitempty"`
	TLSClientAuthSubjectDN            string          `json:"tls_client_auth_subject_dn,omitempty"`
	TLSClientAuthSANDNS               string          `json:"tls_client_auth_san_dns,omitempty"`
	TLSClientAuthSANURI               string          `json:"tls_client_auth_san_uri,omitempty"`
	TLSClientAuthSANIP                string          `json:"tls_client_auth_san_ip,omitempty"`
	TLSClientAuthSANEmail             string          `json:"tls_client_auth_san_email,omitempty"`
	ApplicationType                   string          `json:"application_type,omitempty"`
	SubjectType                       string          `json:"subject_type,omitempty"`
	IDTokenSignedResponseAlg          string          `json:"id_token_signed_response_alg,omitempty"`
	SectorIdentifierURI               string          `json:"sector_identifier_uri,omitempty"`
	ClientName                        string          `json:"client_name,omitempty"`
	ClientURI                         string          `json:"client_uri,omitempty"`
	LogoURI                           string          `json:"logo_uri,omitempty"`
	PolicyURI                         string          `json:"policy_uri,omitempty"`
	TosURI                            string          `json:"tos_uri,omitempty"`
	JWKsURI                           string          `json:"jwks_uri,omitempty"`
	JWKs                              json.RawMessage `json:"jwks,omitempty"`
	Contacts                          []string        `json:"contacts,omitempty"`
	DefaultMaxAge                     *int64          `json:"default_max_age,omitempty"`
	RequireAuthTime                   bool            `json:"require_auth_time,omitempty"`
	DefaultACRValues                  []string        `json:"default_acr_values,omitempty"`
	InitiateLoginURI                  string          `json:"initiate_login_uri,omitempty"`
	RequestURIs                       []string        `json:"request_uris,omitempty"`
	RequestObjectSigningAlg           string          `json:"request_object_signing_alg,omitempty"`
	RequestObjectEncryptionAlg        string          `json:"request_object_encryption_alg,omitempty"`
	RequestObjectEncryptionEnc        string          `json:"request_object_encryption_enc,omitempty"`
	IDTokenEncryptedResponseAlg       string          `json:"id_token_encrypted_response_alg,omitempty"`
	IDTokenEncryptedResponseEnc       string          `json:"id_token_encrypted_response_enc,omitempty"`
	UserInfoEncryptedResponseAlg      string          `json:"userinfo_encrypted_response_alg,omitempty"`
	UserInfoEncryptedResponseEnc      string          `json:"userinfo_encrypted_response_enc,omitempty"`
	AuthorizationEncryptedResponseAlg string          `json:"authorization_encrypted_response_alg,omitempty"`
	AuthorizationEncryptedResponseEnc string          `json:"authorization_encrypted_response_enc,omitempty"`
	IntrospectionEncryptedResponseAlg string          `json:"introspection_encrypted_response_alg,omitempty"`
	IntrospectionEncryptedResponseEnc string          `json:"introspection_encrypted_response_enc,omitempty"`
	IntrospectionSignedResponseAlg    string          `json:"introspection_signed_response_alg,omitempty"`
	UserInfoSignedResponseAlg         string          `json:"userinfo_signed_response_alg,omitempty"`
	PostLogoutRedirectURIs            []string        `json:"post_logout_redirect_uris,omitempty"`
	BackchannelLogoutURI              string          `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired  bool            `json:"backchannel_logout_session_required,omitempty"`

	// Standard metadata the OP knowingly accepts and drops. The decoder
	// ignores unmodelled members anyway, so declaring them records
	// which members have been considered and found to have no
	// behaviour here — an RP sending them is not being ignored by
	// oversight.
	SoftwareID                                 string   `json:"software_id,omitempty"`
	SoftwareVersion                            string   `json:"software_version,omitempty"`
	BackchannelTokenDeliveryMode               string   `json:"backchannel_token_delivery_mode,omitempty"`
	BackchannelClientNotificationEndpoint      string   `json:"backchannel_client_notification_endpoint,omitempty"`
	BackchannelAuthenticationRequestSigningAlg string   `json:"backchannel_authentication_request_signing_alg,omitempty"`
	BackchannelUserCodeParameter               *bool    `json:"backchannel_user_code_parameter,omitempty"`
	AuthorizationDetailsTypes                  []string `json:"authorization_details_types,omitempty"`

	// Metadata the OP does not persist but MUST answer for, because the
	// discovery document advertises the capability the member selects
	// from or because the member asks for an enforcement the OP does not
	// apply per client. Ignoring these silently would either contradict
	// the published metadata or quietly drop a hardening the client
	// asked for, so they are parsed and checked by
	// [validateUnpersistedMetadata].
	AuthorizationSignedResponseAlg        string `json:"authorization_signed_response_alg,omitempty"`
	DPoPBoundAccessTokens                 bool   `json:"dpop_bound_access_tokens,omitempty"`
	TLSClientCertificateBoundAccessTokens bool   `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	RequirePushedAuthorizationRequests    bool   `json:"require_pushed_authorization_requests,omitempty"`
	RequireSignedRequestObject            bool   `json:"require_signed_request_object,omitempty"`

	// SoftwareStatement is parsed only so the handler can detect its
	// presence and reject with invalid_software_statement; v1.0 does
	// not implement RFC 7591 §3.1.1 software statement verification.
	SoftwareStatement string `json:"software_statement,omitempty"`

	// ClientID is parsed solely so the handler can detect that the
	// caller tried to mutate the immutable identifier (RFC 7592 §2.2);
	// the value is otherwise ignored.
	ClientID string `json:"client_id,omitempty"`

	// RFC 7592 reserved response fields. The PUT path MUST reject
	// requests that try to write these values back.
	ClientSecret            json.RawMessage `json:"client_secret,omitempty"`
	ClientSecretExpiresAt   json.RawMessage `json:"client_secret_expires_at,omitempty"`
	ClientIDIssuedAt        json.RawMessage `json:"client_id_issued_at,omitempty"`
	RegistrationAccessToken json.RawMessage `json:"registration_access_token,omitempty"`
	RegistrationClientURI   json.RawMessage `json:"registration_client_uri,omitempty"`
}

// metadataExtras carries the wire fields that are not part of the
// [ClientMetadata] surface but the validator still needs to inspect.
// Returned alongside [ClientMetadata] only when the caller wants to
// reject software_statement or detect a client_id override; the POST
// path uses this to fail with invalid_software_statement, the PUT path
// uses it to enforce immutability.
type metadataExtras struct {
	SoftwareStatement string
	ClientID          string
	ClientSecret      json.RawMessage
	ClientSecretExp   json.RawMessage
	ClientIDIssuedAt  json.RawMessage
	RegAccessToken    json.RawMessage
	RegClientURI      json.RawMessage

	// Members the OP validates but does not persist. See
	// [validateUnpersistedMetadata] for the rule applied to each.
	AuthorizationSignedResponseAlg        string
	DPoPBoundAccessTokens                 bool
	TLSClientCertificateBoundAccessTokens bool
	RequirePushedAuthorizationRequests    bool
	RequireSignedRequestObject            bool
}

// parseClientMetadataWithExtras is the variant the handler uses; it
// returns both the public-shape metadata and the wire extras (software
// statement, attempted client_id) so the call site can reject those
// before running the structural validator.
func parseClientMetadataWithExtras(r io.Reader) (ClientMetadata, metadataExtras, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return ClientMetadata{}, metadataExtras{}, fmt.Errorf("registrationendpoint: read metadata: %w", err)
	}
	// RFC 8259 §8.1. Decoding would turn each such byte into a replacement
	// character, and two different values into one.
	if !utf8.Valid(raw) {
		return ClientMetadata{}, metadataExtras{}, errors.New("registrationendpoint: decode metadata: invalid UTF-8")
	}
	var w metadataWire
	dec := json.NewDecoder(bytes.NewReader(raw))
	// Unmodelled members are dropped rather than rejected: RFC 7591 §2
	// requires the authorization server to ignore metadata it does not
	// understand. Rejecting them locks out every RP library that sends
	// the full standard metadata set, and the members that do carry a
	// meaning the OP owes an answer for are modelled explicitly on
	// [metadataWire] so they reach a validator instead of the floor.
	if err := dec.Decode(&w); err != nil {
		return ClientMetadata{}, metadataExtras{}, fmt.Errorf("registrationendpoint: decode metadata: %w", err)
	}
	// Reject any trailing JSON document. Multiple objects in one
	// body is a parser-confusion vector — a reverse proxy / WAF /
	// audit sink that scans the full body sees a different shape
	// than the OP consumed.
	if !httpx.AtEOF(dec) {
		return ClientMetadata{}, metadataExtras{}, errors.New("registrationendpoint: decode metadata: trailing JSON document")
	}
	m := ClientMetadata{
		RedirectURIs:                      cloneStrings(w.RedirectURIs),
		GrantTypes:                        cloneStrings(w.GrantTypes),
		ResponseTypes:                     cloneStrings(w.ResponseTypes),
		Scope:                             w.Scope,
		TokenEndpointAuthMethod:           w.TokenEndpointAuthMethod,
		TokenEndpointAuthSigningAlg:       w.TokenEndpointAuthSigningAlg,
		TLSClientAuthSubjectDN:            w.TLSClientAuthSubjectDN,
		TLSClientAuthSANDNS:               w.TLSClientAuthSANDNS,
		TLSClientAuthSANURI:               w.TLSClientAuthSANURI,
		TLSClientAuthSANIP:                w.TLSClientAuthSANIP,
		TLSClientAuthSANEmail:             w.TLSClientAuthSANEmail,
		ApplicationType:                   w.ApplicationType,
		SubjectType:                       w.SubjectType,
		IDTokenSignedResponseAlg:          w.IDTokenSignedResponseAlg,
		SectorIdentifierURI:               w.SectorIdentifierURI,
		ClientName:                        w.ClientName,
		ClientURI:                         w.ClientURI,
		LogoURI:                           w.LogoURI,
		PolicyURI:                         w.PolicyURI,
		TosURI:                            w.TosURI,
		JWKsURI:                           w.JWKsURI,
		JWKs:                              normalizeOptionalJSON(w.JWKs),
		Contacts:                          cloneStrings(w.Contacts),
		DefaultMaxAge:                     clone.Int64Ptr(w.DefaultMaxAge),
		RequireAuthTime:                   w.RequireAuthTime,
		DefaultACRValues:                  cloneStrings(w.DefaultACRValues),
		InitiateLoginURI:                  w.InitiateLoginURI,
		RequestURIs:                       cloneStrings(w.RequestURIs),
		RequestObjectSigningAlg:           w.RequestObjectSigningAlg,
		RequestObjectEncryptionAlg:        w.RequestObjectEncryptionAlg,
		RequestObjectEncryptionEnc:        w.RequestObjectEncryptionEnc,
		IDTokenEncryptedResponseAlg:       w.IDTokenEncryptedResponseAlg,
		IDTokenEncryptedResponseEnc:       w.IDTokenEncryptedResponseEnc,
		UserInfoEncryptedResponseAlg:      w.UserInfoEncryptedResponseAlg,
		UserInfoEncryptedResponseEnc:      w.UserInfoEncryptedResponseEnc,
		AuthorizationEncryptedResponseAlg: w.AuthorizationEncryptedResponseAlg,
		AuthorizationEncryptedResponseEnc: w.AuthorizationEncryptedResponseEnc,
		IntrospectionEncryptedResponseAlg: w.IntrospectionEncryptedResponseAlg,
		IntrospectionEncryptedResponseEnc: w.IntrospectionEncryptedResponseEnc,
		IntrospectionSignedResponseAlg:    w.IntrospectionSignedResponseAlg,
		UserInfoSignedResponseAlg:         w.UserInfoSignedResponseAlg,
		PostLogoutRedirectURIs:            cloneStrings(w.PostLogoutRedirectURIs),
		BackchannelLogoutURI:              w.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired:  w.BackchannelLogoutSessionRequired,
	}
	extras := metadataExtras{
		SoftwareStatement: w.SoftwareStatement,
		ClientID:          w.ClientID,
		ClientSecret:      append(json.RawMessage(nil), w.ClientSecret...),
		ClientSecretExp:   append(json.RawMessage(nil), w.ClientSecretExpiresAt...),
		ClientIDIssuedAt:  append(json.RawMessage(nil), w.ClientIDIssuedAt...),
		RegAccessToken:    append(json.RawMessage(nil), w.RegistrationAccessToken...),
		RegClientURI:      append(json.RawMessage(nil), w.RegistrationClientURI...),

		AuthorizationSignedResponseAlg:        w.AuthorizationSignedResponseAlg,
		DPoPBoundAccessTokens:                 w.DPoPBoundAccessTokens,
		TLSClientCertificateBoundAccessTokens: w.TLSClientCertificateBoundAccessTokens,
		RequirePushedAuthorizationRequests:    w.RequirePushedAuthorizationRequests,
		RequireSignedRequestObject:            w.RequireSignedRequestObject,
	}
	return m, extras, nil
}

// normalizeOptionalJSON maps an explicit JSON null to the same empty
// metadata value as an omitted property. RFC 7592 §2.2 defines both forms
// as a request to delete optional client metadata. Keeping the normalisation
// at the wire boundary prevents `jwks: null` from reaching the JWK parser as
// a malformed set while preserving every non-null byte for persistence and
// response round-trips.
func normalizeOptionalJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	return append(json.RawMessage(nil), raw...)
}

// cloneStrings returns a fresh copy of in so a later mutation of the
// caller's slice cannot retroactively change the parsed value. nil
// inputs return nil.
func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	return slices.Clone(in)
}

// Library defaults for the OIDC profile fields when the caller leaves
// them blank. client_secret_basic and web are the OpenID Connect
// Dynamic Client Registration 1.0 §2 defaults; a dynamic client gets
// the public subject type unless pairwise subjects are enabled.
// defaultOPSigningAlg applies when the embedder selected no algorithm.
const (
	defaultAuthMethod      = string(clientauth.MethodSecretBasic)
	defaultSubjectType     = store.SubjectModePublic
	defaultOPSigningAlg    = "ES256"
	defaultApplicationType = "web"
	applicationTypeNative  = "native"
)
