package scenarios_test

import (
	"crypto/x509"
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestScenario_DPOP_029_IntrospectionTokenTypeFollowsTheBinding pins that introspection names the
// token type the token endpoint answered: DPoP for a DPoP-bound token (RFC 9449
// §6.2), Bearer for a certificate-bound or an unbound one.
func TestScenario_DPOP_029_IntrospectionTokenTypeFollowsTheBinding(t *testing.T) {
	t.Parallel()

	const clientID, secret = "rp-token-type", "rp-token-type-secret" //nolint:gosec // test fixture: not a real credential.
	hash, err := op.HashClientSecret(secret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	for name, format := range map[string]store.AccessTokenFormat{
		"JWT": store.AccessTokenFormatJWT, "opaque": store.AccessTokenFormatOpaque,
	} {
		for _, tc := range []struct {
			binding    string
			dpop, cert bool
			want       string
		}{
			{"unbound", false, false, "Bearer"},
			{"certificate", false, true, "Bearer"},
			{"DPoP", true, false, "DPoP"},
			{"DPoP and certificate", true, true, "DPoP"},
		} {
			t.Run(name+"/"+tc.binding, func(t *testing.T) {
				t.Parallel()
				tk := testkit.NewProvider(t, testkit.WithClock(dpopFixedClock{t: dpopAnchor}), testkit.WithOptions(
					scenariokit.WithClientCredentials(), op.WithAccessTokenFormat(format),
					op.WithFeature(feature.DPoP), op.WithFeature(feature.MTLS), op.WithFeature(feature.Introspect),
				))
				tk.RegisterClient(t, testkit.ClientFixture{
					ID: clientID, SecretHash: hash, Scopes: []string{"api"},
					GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_basic",
				})
				key := newDPoPKey(t)
				var cert *x509.Certificate
				if tc.cert {
					cert = mtlsCert(t)
				}
				post := func(path string, form url.Values, cert *x509.Certificate, proof string) map[string]any {
					resp := mtlsServeWithCert(t, tk, http.MethodPost, tk.Issuer+path, form, cert, func(r *http.Request) {
						r.SetBasicAuth(clientID, secret)
						if proof != "" {
							r.Header.Set("DPoP", proof)
						}
					})
					defer func() { _ = resp.Body.Close() }()
					body := scenariokit.DecodeJSON(t, resp)
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("%s status = %d, body = %v", path, resp.StatusCode, body)
					}
					return body
				}
				proof := ""
				if tc.dpop {
					proof = makeDPoPProof(t, key, dpopProofOpts{htu: tk.Issuer + "/oidc/token"})
				}
				issued := post("/oidc/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}}, cert, proof)
				token, _ := issued["access_token"].(string)
				seen := post("/oidc/introspect", url.Values{"token": {token}}, nil, "")

				if issued["token_type"] != tc.want || seen["token_type"] != tc.want {
					t.Errorf("token_type = %v at /token and %v at /introspect, want %s", issued["token_type"], seen["token_type"], tc.want)
				}
				cnf, _ := seen["cnf"].(map[string]any)
				if got, _ := cnf["jkt"].(string); (got == key.jkt) != tc.dpop {
					t.Errorf("cnf.jkt = %q, want the proof key: %v", got, tc.dpop)
				}
				if got, _ := cnf["x5t#S256"].(string); (got != "") != tc.cert {
					t.Errorf("cnf.x5t#S256 = %q, want one: %v", got, tc.cert)
				}
			})
		}
	}
}
