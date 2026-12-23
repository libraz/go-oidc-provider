package scenarios_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestScenario_DPOP_048_ChallengeAlgsMatchDiscoveryAndVerifier pins that the algs of a
// DPoP challenge (RFC 9449 §7.1), dpop_signing_alg_values_supported, and the
// proofs the OP accepts name the same algorithms. Without the feature the OP
// lists none and challenges with Bearer.
func TestScenario_DPOP_048_ChallengeAlgsMatchDiscoveryAndVerifier(t *testing.T) {
	t.Parallel()

	challenge := func(tk *testkit.Provider) string {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, tk.Server.URL+"/oidc/userinfo", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "DPoP unknown-token")
		resp, err := tk.HTTPClient(nil).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("/userinfo status = %d, want 401", resp.StatusCode)
		}
		return resp.Header.Get("WWW-Authenticate")
	}
	listed := func(tk *testkit.Provider) []string {
		resp, err := tk.HTTPClient(nil).Get(tk.Server.URL + "/.well-known/openid-configuration") //nolint:noctx // test request
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		values, _ := scenariokit.DecodeJSON(t, resp)["dpop_signing_alg_values_supported"].([]any)
		out := make([]string, 0, len(values))
		for _, v := range values {
			out = append(out, v.(string))
		}
		slices.Sort(out)
		return out
	}

	off := testkit.NewProvider(t)
	if got := challenge(off); !strings.HasPrefix(got, "Bearer ") || strings.Contains(got, "algs=") || len(listed(off)) != 0 {
		t.Errorf("without DPoP: challenge = %q, discovery lists %v; want a Bearer challenge and no algorithm", got, listed(off))
	}

	f := newDPoPFixture(t, scenariokit.WithClientCredentials())
	got := challenge(f.tk)
	_, rest, found := strings.Cut(got, `algs="`)
	list, _, closed := strings.Cut(rest, `"`)
	if !strings.HasPrefix(got, "DPoP ") || !found || !closed {
		t.Fatalf("challenge = %q, want the DPoP scheme with algs", got)
	}
	advertised := strings.Split(list, " ")
	slices.Sort(advertised)

	var accepted []string
	for alg, key := range proofKeys(t) {
		proof := signedProof(t, alg, key, f.tokenHTU())
		resp := f.postToken(t, url.Values{"grant_type": {"client_credentials"}}, proof)
		body := scenariokit.DecodeJSON(t, resp)
		_ = resp.Body.Close()
		// The proof is judged before the client's grant types.
		if body["error"] != "invalid_request" {
			accepted = append(accepted, string(alg))
		}
	}
	slices.Sort(accepted)
	if !slices.Equal(advertised, listed(f.tk)) || !slices.Equal(advertised, accepted) {
		t.Errorf("challenge names %v, discovery %v, accepted proofs %v; want the same", advertised, listed(f.tk), accepted)
	}
}

// proofKeys returns one key for each asymmetric algorithm a proof could name.
func proofKeys(t *testing.T) map[josev4.SignatureAlgorithm]crypto.Signer {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec := func(curve elliptic.Curve) crypto.Signer {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	return map[josev4.SignatureAlgorithm]crypto.Signer{
		josev4.ES256: ec(elliptic.P256()), josev4.ES384: ec(elliptic.P384()), josev4.ES512: ec(elliptic.P521()),
		josev4.EdDSA: edKey, josev4.RS256: rsaKey, josev4.PS256: rsaKey, josev4.PS384: rsaKey, josev4.PS512: rsaKey,
	}
}

func signedProof(t *testing.T, alg josev4.SignatureAlgorithm, key crypto.Signer, htu string) string {
	t.Helper()
	signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: alg, Key: key}, (&josev4.SignerOptions{}).
		WithType("dpop+jwt").WithHeader("jwk", josev4.JSONWebKey{Key: key.Public(), Algorithm: string(alg), Use: "sig"}))
	if err != nil {
		t.Fatalf("%s: NewSigner: %v", alg, err)
	}
	proof, err := jwt.Signed(signer).Claims(map[string]any{
		"htm": http.MethodPost, "htu": htu, "iat": dpopAnchor.Unix(), "jti": "algs-" + string(alg),
	}).Serialize()
	if err != nil {
		t.Fatalf("%s: Serialize: %v", alg, err)
	}
	return proof
}
