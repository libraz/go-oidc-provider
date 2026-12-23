package scenarios_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

func newFormatClient(t *testing.T, opts ...op.Option) (tk *testkit.Provider, clientID, secret string) {
	t.Helper()
	clientID, secret = "rp-token-format", "rp-token-format-secret" //nolint:gosec // G101: test fixture, not a real credential.
	hash, err := op.HashClientSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	tk = testkit.NewProvider(t, testkit.WithOptions(append(opts, scenariokit.WithClientCredentials())...))
	tk.RegisterClient(t, testkit.ClientFixture{
		ID: clientID, SecretHash: hash, Scopes: []string{"api"}, GrantTypes: []string{"client_credentials"},
		Resources: []string{"https://opaque.example/", "https://jwt.example/"}, TokenEndpointAuthMethod: "client_secret_basic",
	})
	return tk, clientID, secret
}

// TestScenario_TFJ_002_DefaultAccessTokenIsSignedES256 issues a JWT access
// token with no signing option set.
//
// Spec: RFC 9068 §2.1.
func TestScenario_TFJ_002_DefaultAccessTokenIsSignedES256(t *testing.T) {
	t.Parallel()
	tk, clientID, secret := newFormatClient(t)
	jws, err := josev4.ParseSignedCompact(clientCredentialsToken(t, tk, clientID, secret, nil), []josev4.SignatureAlgorithm{josev4.ES256})
	if err != nil {
		t.Fatalf("access token is not an ES256 JWS: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tk.Server.URL+"/oidc/jwks", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	published, _ := scenariokit.DecodeJSON(t, resp)["keys"].([]any)
	for _, key := range published {
		if key, _ := key.(map[string]any); key["kid"] == jws.Signatures[0].Header.KeyID && key["alg"] == "ES256" {
			return
		}
	}
	t.Errorf("kid %q is not an ES256 key of %v", jws.Signatures[0].Header.KeyID, published)
}

// TestScenario_RI_066_ResourceSelectsTokenFormat asks for one resource at a
// time from a client that may use both.
//
// Spec: RFC 8707 §2.
func TestScenario_RI_066_ResourceSelectsTokenFormat(t *testing.T) {
	t.Parallel()
	tk, clientID, secret := newFormatClient(t, op.WithAccessTokenFormatPerAudience(map[string]op.AccessTokenFormat{
		"https://opaque.example/": op.AccessTokenFormatOpaque,
		"https://jwt.example/":    op.AccessTokenFormatJWT,
	}))
	for resource, dots := range map[string]int{"https://opaque.example/": 0, "https://jwt.example/": 2} {
		token := clientCredentialsToken(t, tk, clientID, secret, url.Values{"resource": {resource}})
		if got := strings.Count(token, "."); got != dots {
			t.Errorf("%s: token has %d dots, want %d", resource, got, dots)
		}
	}
}
