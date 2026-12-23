package registrationendpoint_test

import (
	"crypto/elliptic"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
)

const selfSignedMethod = "self_signed_tls_client_auth"

// certificateSets returns one-key sets for each curve a client certificate may
// have, with each way to declare the key.
func certificateSets(tb testing.TB) map[string]string {
	tb.Helper()
	out := map[string]string{}
	for alg, curve := range map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()} {
		key := josev4.JSONWebKey{Key: newECKey(tb, curve).Public(), KeyID: "cert"}
		out[curve.Params().Name] = keySet(marshalJWK(tb, key))
		key.Use = "sig"
		out[curve.Params().Name+", use sig"] = keySet(marshalJWK(tb, key))
		key.Use, key.Algorithm = "", alg
		out[curve.Params().Name+", alg "+alg] = keySet(marshalJWK(tb, key))
	}
	return out
}

// TestSelfSignedTLSClientAuth_KeyOnlyNamesTheCertificate pins that a client
// identified by its certificate registers a key of any curve a certificate may
// have, although the OP verifies no signature with it, on every way in.
func TestSelfSignedTLSClientAuth_KeyOnlyNamesTheCertificate(t *testing.T) {
	t.Parallel()
	for name, jwks := range certificateSets(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, op.DynamicRegistration{}, op.WithFeature(feature.MTLS),
				op.WithStaticClients(op.SelfSignedTLSClientAuthClient{
					ID: "static", JWKS: []byte(jwks), RedirectURIs: []string{keyOpsRedirect}, Scopes: []string{"openid"},
				}))
			body := minimalMetadata()
			body["token_endpoint_auth_method"], body["jwks"] = selfSignedMethod, json.RawMessage(jwks)
			f.register(t, body)

			body["jwks"] = json.RawMessage(keySet(usableKey("before")))
			created := f.register(t, body)
			body["jwks"] = json.RawMessage(jwks)
			resp := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken, body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				raw, _ := io.ReadAll(resp.Body)
				t.Errorf("update that changes jwks: status = %d, body = %s", resp.StatusCode, raw)
			}
		})
	}
}

// TestSelfSignedTLSClientAuth_CertificateKeyDoesNotSign pins that a key kept
// for the certificate alone does not stand in for a request object key.
func TestSelfSignedTLSClientAuth_CertificateKeyDoesNotSign(t *testing.T) {
	t.Parallel()
	f := newFixture(t, op.DynamicRegistration{}, op.WithFeature(feature.MTLS), op.WithFeature(feature.JAR))
	_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
	body := minimalMetadata()
	body["token_endpoint_auth_method"], body["request_object_signing_alg"] = selfSignedMethod, "ES256"
	body["jwks"] = json.RawMessage(certificateSets(t)["P-384, alg ES384"])
	resp := f.post(t, body, iat)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "usable key for request_object_signing_alg") {
		t.Errorf("status = %d, body = %s; want 400 for the missing signing key", resp.StatusCode, raw)
	}
}
