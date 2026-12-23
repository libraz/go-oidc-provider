package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
)

const suiteBase = "https://localhost.emobix.co.uk:8443/test/a/go-oidc-oidcc-dynamic"

// TestRegistration_ConformanceSuiteMetadata posts the metadata each module of
// the plans that register dynamically sends. The one refusal is session-scoped
// back-channel logout, which discovery says the OP does not have.
func TestRegistration_ConformanceSuiteMetadata(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := map[string]any{"keys": []any{map[string]any{
		"kty": "RSA", "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}}
	const fragment = "#47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
	requestURI := []string{suiteBase + "/requesturi/abcdefghijklmnopqrstuvwxyz" + fragment}
	bothGrants := []string{"authorization_code", "refresh_token"}

	modules := map[string]struct {
		members map[string]any // a nil value removes the member
		// The description of a refusal: for a feature the OP does not have,
		// and for RS256 at an OP that signs with ES256.
		refused, needsRS256 string
	}{
		"oidcc-server":                         {},
		"oidcc-idtoken-rs256":                  {members: map[string]any{"id_token_signed_response_alg": "RS256"}, needsRS256: "id_token_signed_response_alg RS256 is not supported (the OP signs with ES256)"},
		"oidcc-userinfo-rs256":                 {members: map[string]any{"userinfo_signed_response_alg": "RS256"}, needsRS256: "userinfo_signed_response_alg RS256 is not supported (the OP signs with ES256)"},
		"oidcc-ensure-redirect-uri":            {members: map[string]any{"redirect_uris": []string{suiteBase + "/callback", "https://example.org/redirect"}}},
		"oidcc-redirect-uri-query-ok":          {members: map[string]any{"redirect_uris": []string{suiteBase + "/callback?foo=bar"}}},
		"oidcc-registration-logo-uri":          {members: map[string]any{"logo_uri": "https://localhost.emobix.co.uk:8443/images/openid.png"}},
		"oidcc-registration-policy-uri":        {members: map[string]any{"policy_uri": "https://localhost.emobix.co.uk:8443/images/openid.png"}},
		"oidcc-registration-tos-uri":           {members: map[string]any{"tos_uri": "https://openid.net/"}},
		"oidcc-registration-jwks-uri":          {members: map[string]any{"jwks": nil, "jwks_uri": suiteBase + "/client1_jwks"}},
		"oidcc-refresh-token":                  {members: map[string]any{"grant_types": bothGrants}},
		"oidcc-refresh-token-rp-key-rotation":  {members: map[string]any{"jwks": nil, "jwks_uri": suiteBase + "/client1_jwks", "grant_types": bothGrants}},
		"oidcc-request-uri-unsigned":           {members: map[string]any{"request_uris": requestURI}},
		"oidcc-request-uri-signed-rs256":       {members: map[string]any{"request_uris": requestURI, "request_object_signing_alg": "RS256"}},
		"private_key_jwt naming its algorithm": {members: map[string]any{"token_endpoint_auth_signing_alg": "RS256"}},
		"a secret with an assertion algorithm": {members: map[string]any{"token_endpoint_auth_method": "client_secret_basic", "token_endpoint_auth_signing_alg": "ES256"}},
		"oidcc-backchannel-rp-initiated-logout": {members: map[string]any{
			"token_endpoint_auth_method":          "client_secret_basic",
			"post_logout_redirect_uris":           []string{suiteBase + "/post_logout_redirect"},
			"backchannel_logout_uri":              suiteBase + "/backchannel_logout",
			"backchannel_logout_session_required": true,
		}, refused: "backchannel_logout_session_required is not supported"},
	}

	for _, alg := range []string{"ES256", "RS256"} {
		cfg := baseTestConfig("127.0.0.1:9443")
		cfg.enableDCR = true
		cfg.signingAlg = alg
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		provider, closeBackend, err := buildProvider(t.Context(), cfg, logger)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(closeBackend)
		for name, module := range modules {
			t.Run(alg+"/"+name, func(t *testing.T) {
				t.Parallel()
				refused := module.refused
				if alg != "RS256" && module.needsRS256 != "" {
					refused = module.needsRS256
				}
				body := map[string]any{ //nolint:gosec // an auth method name, no credential
					"client_name":                name,
					"grant_types":                []string{"authorization_code"},
					"response_types":             []string{"code"},
					"redirect_uris":              []string{suiteBase + "/callback"},
					"contacts":                   []string{"certification@oidf.org"},
					"token_endpoint_auth_method": "private_key_jwt",
					"jwks":                       jwks,
				}
				maps.Copy(body, module.members)
				maps.DeleteFunc(body, func(_ string, v any) bool { return v == nil })
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.issuer+"/oidc/register", bytes.NewReader(raw))
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				provider.ServeHTTP(rec, req)
				var answer struct {
					Description string `json:"error_description"`
					AuthMethod  string `json:"token_endpoint_auth_method"`
					AuthAlg     any    `json:"token_endpoint_auth_signing_alg"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
					t.Fatal(err)
				}
				want := http.StatusCreated
				if refused != "" {
					want = http.StatusBadRequest
				}
				if rec.Code != want || answer.Description != refused {
					t.Errorf("status = %d, want %d: %s", rec.Code, want, rec.Body)
				}
				// Only a client that signs an assertion is told its algorithm.
				var alg any
				if answer.AuthMethod == "private_key_jwt" {
					alg = body["token_endpoint_auth_signing_alg"]
				}
				if answer.AuthAlg != alg {
					t.Errorf("token_endpoint_auth_signing_alg = %v, want %v", answer.AuthAlg, alg)
				}
			})
		}
	}
}
