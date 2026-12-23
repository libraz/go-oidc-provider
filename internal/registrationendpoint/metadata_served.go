package registrationendpoint

import (
	"slices"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/discovery"
	internaljose "github.com/libraz/go-oidc-provider/internal/jose"
)

// servedMember pairs a metadata member with the list the discovery document
// publishes for it.
type servedMember struct {
	name, value, stored string
	list                string
	advertised          []string
}

// servedMembers lists the members a client sets to use a feature of the OP.
func servedMembers(m, stored ClientMetadata, doc *discovery.Document) []servedMember {
	return []servedMember{
		{"token_endpoint_auth_signing_alg", m.TokenEndpointAuthSigningAlg, stored.TokenEndpointAuthSigningAlg, "token_endpoint_auth_signing_alg_values_supported", doc.TokenEndpointAuthSigningAlgValuesSupported},
		{"id_token_signed_response_alg", m.IDTokenSignedResponseAlg, stored.IDTokenSignedResponseAlg, "id_token_signing_alg_values_supported", doc.IDTokenSigningAlgValuesSupported},
		{"id_token_encrypted_response_alg", m.IDTokenEncryptedResponseAlg, stored.IDTokenEncryptedResponseAlg, "id_token_encryption_alg_values_supported", doc.IDTokenEncryptionAlgValuesSupported},
		{"id_token_encrypted_response_enc", m.IDTokenEncryptedResponseEnc, stored.IDTokenEncryptedResponseEnc, "id_token_encryption_enc_values_supported", doc.IDTokenEncryptionEncValuesSupported},
		{"userinfo_signed_response_alg", m.UserInfoSignedResponseAlg, stored.UserInfoSignedResponseAlg, "userinfo_signing_alg_values_supported", doc.UserInfoSigningAlgValuesSupported},
		{"userinfo_encrypted_response_alg", m.UserInfoEncryptedResponseAlg, stored.UserInfoEncryptedResponseAlg, "userinfo_encryption_alg_values_supported", doc.UserInfoEncryptionAlgValuesSupported},
		{"userinfo_encrypted_response_enc", m.UserInfoEncryptedResponseEnc, stored.UserInfoEncryptedResponseEnc, "userinfo_encryption_enc_values_supported", doc.UserInfoEncryptionEncValuesSupported},
		{"authorization_encrypted_response_alg", m.AuthorizationEncryptedResponseAlg, stored.AuthorizationEncryptedResponseAlg, "authorization_encryption_alg_values_supported", doc.AuthorizationEncryptionAlgValuesSupported},
		{"authorization_encrypted_response_enc", m.AuthorizationEncryptedResponseEnc, stored.AuthorizationEncryptedResponseEnc, "authorization_encryption_enc_values_supported", doc.AuthorizationEncryptionEncValuesSupported},
		{"introspection_signed_response_alg", m.IntrospectionSignedResponseAlg, stored.IntrospectionSignedResponseAlg, "introspection_signing_alg_values_supported", doc.IntrospectionSigningAlgValuesSupported},
		{"introspection_encrypted_response_alg", m.IntrospectionEncryptedResponseAlg, stored.IntrospectionEncryptedResponseAlg, "introspection_encryption_alg_values_supported", doc.IntrospectionEncryptionAlgValuesSupported},
		{"introspection_encrypted_response_enc", m.IntrospectionEncryptedResponseEnc, stored.IntrospectionEncryptedResponseEnc, "introspection_encryption_enc_values_supported", doc.IntrospectionEncryptionEncValuesSupported},
		{"request_object_signing_alg", m.RequestObjectSigningAlg, stored.RequestObjectSigningAlg, "request_object_signing_alg_values_supported", doc.RequestObjectSigningAlgValuesSupported},
		{"request_object_encryption_alg", m.RequestObjectEncryptionAlg, stored.RequestObjectEncryptionAlg, "request_object_encryption_alg_values_supported", doc.RequestObjectEncryptionAlgValuesSupported},
		{"request_object_encryption_enc", m.RequestObjectEncryptionEnc, stored.RequestObjectEncryptionEnc, "request_object_encryption_enc_values_supported", doc.RequestObjectEncryptionEncValuesSupported},
	}
}

// validateServedMembers refuses a member whose feature is off: the document
// publishes no value for it, so the OP would store a wish it never fulfils. A
// member that keeps its stored value passes, so a client registered before the
// feature was turned off can still be updated.
func validateServedMembers(m ClientMetadata, profile profilePolicy) error {
	if profile.discovery == nil {
		return nil
	}
	var stored ClientMetadata
	if profile.stored != nil {
		stored = *profile.stored
		if stored.UserInfoSignedResponseAlg == "" && stored.UserInfoEncryptedResponseAlg != "" {
			stored.UserInfoSignedResponseAlg = profile.opAlg() // as [clientToResponse] reports it
		}
	}
	for _, member := range servedMembers(m, stored, profile.discovery) {
		if member.value != "" && member.value != member.stored && len(member.advertised) == 0 {
			return errNotServed(member.name, member.list)
		}
	}
	added := func(uri string) bool { return !slices.Contains(stored.RequestURIs, uri) }
	if !profile.discovery.RequestURIParameterSupported && slices.ContainsFunc(m.RequestURIs, added) {
		return errNotServed("request_uris", "request_uri_parameter_supported")
	}
	return nil
}

// leaveOutUnasked drops the members that ask nothing of the OP and that it has
// no use for, so a client library that always sends them can register:
// the assertion algorithm of a client that signs no assertion, algorithms of
// request objects no endpoint takes, and refresh_token beside another grant at
// an OP that issues no refresh token. The response shows the client what it got
// (RFC 7591 §3.2.1). A stored value is kept, and an algorithm the OP admits
// nowhere stays for the validator to refuse.
func leaveOutUnasked(m ClientMetadata, jwePolicy internaljose.JWEPolicy, profile profilePolicy) ClientMetadata {
	var stored ClientMetadata
	if profile.stored != nil {
		stored = *profile.stored
	}
	unasked := func(alg, storedAlg string) bool {
		return alg != storedAlg && validateSigningAlg("", alg, profile.signingAlgs) == nil
	}
	if m.TokenEndpointAuthMethod != string(clientauth.MethodPrivateKeyJWT) &&
		unasked(m.TokenEndpointAuthSigningAlg, stored.TokenEndpointAuthSigningAlg) {
		m.TokenEndpointAuthSigningAlg = ""
	}
	doc := profile.discovery
	if doc == nil {
		return m
	}
	if len(doc.RequestObjectSigningAlgValuesSupported) == 0 {
		if unasked(m.RequestObjectSigningAlg, stored.RequestObjectSigningAlg) {
			m.RequestObjectSigningAlg = ""
		}
		if (m.RequestObjectEncryptionAlg != stored.RequestObjectEncryptionAlg || m.RequestObjectEncryptionEnc != stored.RequestObjectEncryptionEnc) &&
			validateRequestObjectEncryption(m.RequestObjectEncryptionAlg, m.RequestObjectEncryptionEnc, jwePolicy, nil) == nil {
			m.RequestObjectEncryptionAlg, m.RequestObjectEncryptionEnc = "", ""
		}
	}
	m.GrantTypes = withoutUnservedRefresh(m.GrantTypes, stored.GrantTypes, doc.GrantTypesSupported)
	return m
}

// withoutUnservedRefresh drops refresh_token beside another grant when the OP
// does not serve it and the client does not hold it.
func withoutUnservedRefresh(requested, stored, served []string) []string {
	const refresh = "refresh_token"
	if slices.Contains(served, refresh) || slices.Contains(stored, refresh) {
		return requested
	}
	others := slices.DeleteFunc(slices.Clone(requested), func(g string) bool { return g == refresh })
	if len(others) == 0 {
		return requested
	}
	return others
}

func errNotServed(member, list string) error {
	return errInvalidClientMetadata(member + " is not supported: the OP does not advertise " + list)
}

// validateGrantOffer refuses a registration at an OP without
// authorization_code, which every registered client needs. It runs before the
// other rules, whose messages would point at redirect_uris.
func validateGrantOffer(requested, allowed []string) error {
	if slices.Contains(allowed, "authorization_code") {
		return nil
	}
	if err := validateGrantTypes(requested, allowed); err != nil {
		return err
	}
	return errInvalidClientMetadata("the OP offers no grant a registered client can use")
}

// withStored adds the values a client already holds to what it may ask for.
func withStored(allowed, stored []string) []string {
	return append(slices.Clone(allowed), stored...)
}
