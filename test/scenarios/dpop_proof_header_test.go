package scenarios_test

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// requireProofHeaderRefused redeems a code once per header, each on a proof
// that is good but for that header, and then with an unchanged one.
func requireProofHeaderRefused(t *testing.T, headers map[string]func(key dpopKey, header map[string]any)) {
	t.Helper()
	f := newDPoPFixture(t)
	key := newDPoPKey(t)
	redeem := func(name string, change func(dpopKey, map[string]any)) (int, map[string]any) {
		code, verifier := f.runFlow(t)
		header := map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": key.jwk}
		change(key, header)
		resp := f.postToken(t, url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.redirect}, "code_verifier": {verifier},
		}, signRawProof(t, key, header, map[string]any{
			"htm": http.MethodPost, "htu": f.tokenHTU(), "iat": dpopAnchor.Unix(), "jti": name,
		}))
		defer resp.Body.Close()
		return resp.StatusCode, scenariokit.DecodeJSON(t, resp)
	}
	for name, change := range headers {
		if status, body := redeem(name, change); status != http.StatusBadRequest || body["error"] != "invalid_request" {
			t.Errorf("%s: status = %d, body = %v; want 400 invalid_request", name, status, body)
		}
	}
	if status, body := redeem("control", func(dpopKey, map[string]any) {}); status != http.StatusOK || body["token_type"] != "DPoP" {
		t.Errorf("control: status = %d, body = %v; want a bound token", status, body)
	}
}

// signRawProof signs with HMAC under an HS alg, leaves the signature out under
// none, and uses the EC key otherwise. The HMAC key is the oct jwk when the
// header has one.
func signRawProof(t *testing.T, key dpopKey, header, claims map[string]any) string {
	t.Helper()
	segment := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	input := segment(header) + "." + segment(claims)
	digest := sha256.Sum256([]byte(input))
	var signature []byte
	switch header["alg"] {
	case "none":
	case "HS256":
		mac := hmac.New(sha256.New, symmetricProofKey())
		mac.Write([]byte(input))
		signature = mac.Sum(nil)
	default:
		r, s, err := ecdsa.Sign(rand.Reader, key.priv.(*ecdsa.PrivateKey), digest[:])
		if err != nil {
			t.Fatal(err)
		}
		signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func symmetricProofKey() []byte { return []byte("0123456789abcdef0123456789abcdef") }

// TestScenario_DPOP_008_ProofAlgMustBeAsymmetric varies the alg header of a
// proof that carries a good public key.
//
// Spec: RFC 9449 §4.2.
func TestScenario_DPOP_008_ProofAlgMustBeAsymmetric(t *testing.T) {
	t.Parallel()
	set := func(alg any) func(dpopKey, map[string]any) {
		return func(_ dpopKey, header map[string]any) { header["alg"] = alg }
	}
	requireProofHeaderRefused(t, map[string]func(dpopKey, map[string]any){
		"none": set("none"), "symmetric": set("HS256"), "unknown": set("XS256"), "number": set(256),
		"missing": func(_ dpopKey, header map[string]any) { delete(header, "alg") },
	})
}

// TestScenario_DPOP_009_ProofKeyMustBeAnObject varies the JSON type of the jwk
// header.
//
// Spec: RFC 9449 §4.2.
func TestScenario_DPOP_009_ProofKeyMustBeAnObject(t *testing.T) {
	t.Parallel()
	set := func(jwk any) func(dpopKey, map[string]any) {
		return func(_ dpopKey, header map[string]any) { header["jwk"] = jwk }
	}
	requireProofHeaderRefused(t, map[string]func(dpopKey, map[string]any){
		"string": set("jwk"), "number": set(1), "boolean": set(true), "null": set(nil), "array": set([]any{}), "empty": set(map[string]any{}),
		"missing": func(_ dpopKey, header map[string]any) { delete(header, "jwk") },
	})
}

// TestScenario_DPOP_010_PrivateKeyInProofRejected puts the private key of the
// proof into its jwk header.
//
// Spec: RFC 9449 §4.3, RFC 7517 §4.
func TestScenario_DPOP_010_PrivateKeyInProofRejected(t *testing.T) {
	t.Parallel()
	requireProofHeaderRefused(t, map[string]func(dpopKey, map[string]any){
		"private": func(key dpopKey, header map[string]any) { header["jwk"] = josev4.JSONWebKey{Key: key.priv} },
	})
}

// TestScenario_DPOP_011_SymmetricKeyInProofRejected puts an oct key into the
// jwk header, under an alg that key could verify and under the usual one.
//
// Spec: RFC 9449 §4.2, §4.3.
func TestScenario_DPOP_011_SymmetricKeyInProofRejected(t *testing.T) {
	t.Parallel()
	symmetric := func(alg string) func(dpopKey, map[string]any) {
		return func(_ dpopKey, header map[string]any) {
			header["alg"] = alg
			header["jwk"] = map[string]string{"kty": "oct", "k": base64.RawURLEncoding.EncodeToString(symmetricProofKey())}
		}
	}
	requireProofHeaderRefused(t, map[string]func(dpopKey, map[string]any){"HS256": symmetric("HS256"), "ES256": symmetric("ES256")})
}
