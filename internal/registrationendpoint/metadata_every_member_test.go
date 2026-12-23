//nolint:testpackage // wires package-local dependencies into the HTTP handler.
package registrationendpoint

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestMetadata_EveryAcceptedMemberIsReported requires the registration, read
// and update responses to carry every member the OP accepted (RFC 7591
// §3.2.1), each with the submitted value.
func TestMetadata_EveryAcceptedMemberIsReported(t *testing.T) {
	t.Parallel()

	const redirectURI = "https://rp.example.com/cb"
	sectorServer := newTLSSectorServer(t, http.StatusOK, `["`+redirectURI+`"]`)
	jwks := newClientJWKS(t)
	base := map[string]any{
		"redirect_uris": []string{redirectURI}, "grant_types": []string{"authorization_code", "refresh_token"},
		"response_types": []string{"code"}, "application_type": "web", "scope": "openid profile",
		"id_token_signed_response_alg": "ES256",
	}
	//nolint:gosec // G101: auth-method names, not credentials.
	for name, members := range map[string]map[string]any{
		"display and login": {
			"token_endpoint_auth_method": "client_secret_basic", "client_name": "RP", "contacts": []string{"ops@rp.example.com"},
			"client_uri": "https://rp.example.com/", "logo_uri": "https://rp.example.com/logo.png",
			"policy_uri": "https://rp.example.com/privacy", "tos_uri": "https://rp.example.com/terms",
			"initiate_login_uri": "https://rp.example.com/login", "default_max_age": 3600, "require_auth_time": true,
			"default_acr_values": []string{"urn:example:silver"}, "subject_type": "public",
			"post_logout_redirect_uris": []string{"https://rp.example.com/bye"},
			"backchannel_logout_uri":    "https://rp.example.com/backchannel",
		},
		"keys and signing": {
			"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_signing_alg": "ES256", "jwks": jwks,
			"subject_type": "pairwise", "sector_identifier_uri": sectorServer.URL,
			"request_object_signing_alg": "ES256", "request_uris": []string{"https://rp.example.com/request.jwt"},
			"introspection_signed_response_alg": "ES256", "authorization_signed_response_alg": "ES256",
			"require_signed_request_object": true,
		},
		"encryption": {
			"token_endpoint_auth_method": "none", "jwks_uri": "https://rp.example.com/jwks.json",
			"request_object_encryption_alg": "ECDH-ES", "request_object_encryption_enc": "A256GCM",
			"id_token_encrypted_response_alg": "RSA-OAEP-256", "id_token_encrypted_response_enc": "A256GCM",
			"userinfo_signed_response_alg":    "ES256",
			"userinfo_encrypted_response_alg": "RSA-OAEP-256", "userinfo_encrypted_response_enc": "A128GCM",
			"authorization_encrypted_response_alg": "RSA-OAEP-256", "authorization_encrypted_response_enc": "A256GCM",
			"introspection_signed_response_alg":    "ES256",
			"introspection_encrypted_response_alg": "RSA-OAEP-256", "introspection_encrypted_response_enc": "A256GCM",
		},
		"tls_client_auth_subject_dn": {"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_subject_dn": "CN=rp"},
		"tls_client_auth_san_dns":    {"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": "rp.example.com"},
		"tls_client_auth_san_uri":    {"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_uri": "https://rp.example.com"},
		"tls_client_auth_san_ip":     {"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_ip": "192.0.2.1"},
		"tls_client_auth_san_email":  {"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_email": "rp@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			server := httptest.NewServer(Handler(Deps{
				Issuer: "https://op.example.com", RegisterPath: "/register", Open: true,
				Clients: st, InitialAccessTokens: st.InitialAccessTokens(), RegistrationAccessTokens: st.RegistrationAccessTokens(),
				SectorResolver: newSectorTestResolver(sectorServer), PairwiseEnabled: true,
				RequireSignedRequestObject: true, MTLSClientAuth: true,
				RequestObjectEncryptionAlgs: []string{"ECDH-ES"},
				AllowedClientAuthMethods:    []clientauth.Method{"client_secret_basic", "private_key_jwt", "none", "tls_client_auth"},
			}))
			t.Cleanup(server.Close)
			submitted := maps.Clone(base)
			maps.Copy(submitted, members)
			reported := func(label string, body map[string]any) {
				for member, want := range submitted {
					if _, ok := body[member]; !ok {
						t.Errorf("%s: %s is not reported", label, member)
						continue
					}
					assertMetadataValue(t, label, body, member, want)
				}
			}

			created := doMetadataRequest(t, server.Client(), http.MethodPost, server.URL+"/register", "", submitted, http.StatusCreated)
			reported("POST", created)
			target := server.URL + "/register/" + requiredString(t, created, "client_id")
			rat := requiredString(t, created, "registration_access_token")
			reported("GET", doMetadataRequest(t, server.Client(), http.MethodGet, target, rat, nil, http.StatusOK))
			submitted["client_id"] = created["client_id"]
			reported("PUT", doMetadataRequest(t, server.Client(), http.MethodPut, target, rat, submitted, http.StatusOK))
		})
	}
}
