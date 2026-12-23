package op_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// publishedEncryptionKey returns the only use=enc key the OP publishes.
func publishedEncryptionKey(t *testing.T, tk *testkit.Provider) josev4.JSONWebKey {
	t.Helper()
	resp := getJSON(t, tk.Server.URL+"/oidc/jwks")
	defer func() { _ = resp.Body.Close() }()
	var set josev4.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		t.Fatalf("decode JWKS: %v", err)
	}
	var found []josev4.JSONWebKey
	for _, k := range set.Keys {
		if k.Use == "enc" {
			found = append(found, k)
		}
	}
	if len(found) != 1 {
		t.Fatalf("use=enc keys=%d want 1", len(found))
	}
	return found[0]
}

// TestAuthorize_EncryptedRequestObjectFollowsTheAdvertisement sends a request
// object encrypted with each ECDH alg to the published key. The OP accepts
// exactly the algs its discovery document lists, and a published JWK `alg`
// (RFC 7517 §4.4) never names fewer algs than discovery does.
func TestAuthorize_EncryptedRequestObjectFollowsTheAdvertisement(t *testing.T) {
	t.Parallel()

	ecAlgs := []string{"ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"}
	for name, tc := range map[string]struct {
		declared   string
		narrowed   []string
		advertised []string
		jwkAlg     string
	}{
		"declared":            {declared: "ECDH-ES+A256KW", advertised: []string{"ECDH-ES+A256KW"}, jwkAlg: "ECDH-ES+A256KW"},
		"undeclared":          {advertised: ecAlgs},
		"undeclared narrowed": {narrowed: []string{"ECDH-ES+A128KW"}, advertised: []string{"ECDH-ES+A128KW"}, jwkAlg: "ECDH-ES+A128KW"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
			opts := []op.Option{
				op.WithFeature(feature.JAR),
				op.WithEncryptionKeyset(op.EncryptionKeyset{
					{KeyID: "enc-ec", PrivateKey: mustECDSA(t, elliptic.P256()), Algorithm: tc.declared},
				}),
			}
			if tc.narrowed != nil {
				opts = append(opts, op.WithSupportedEncryptionAlgs(op.EncryptionAlgs{KeyManagement: tc.narrowed}))
			}
			tk := testkit.NewProvider(t, testkit.WithClock(fakeClock{now: now}), testkit.WithOptions(opts...))

			resp := getJSON(t, tk.Server.URL+"/.well-known/openid-configuration")
			defer func() { _ = resp.Body.Close() }()
			var doc map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
				t.Fatalf("decode discovery: %v", err)
			}
			if got := toStrings(t, doc["request_object_encryption_alg_values_supported"]); !slices.Equal(got, tc.advertised) {
				t.Errorf("request_object_encryption_alg_values_supported=%v want %v", got, tc.advertised)
			}
			key := publishedEncryptionKey(t, tk)
			if key.Algorithm != tc.jwkAlg {
				t.Errorf("published JWK alg=%q want %q", key.Algorithm, tc.jwkAlg)
			}

			rpKey := mustECDSA(t, elliptic.P256())
			jwks, err := json.Marshal(josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
				Key: &rpKey.PublicKey, KeyID: "rp-sig", Algorithm: string(josev4.ES256), Use: "sig",
			}}})
			if err != nil {
				t.Fatalf("marshal JWKS: %v", err)
			}
			const redirect = "https://rp.test.invalid/callback"
			rp := tk.RegisterClient(t, testkit.ClientFixture{
				ID: "rp-enc", PublicClient: true, RedirectURIs: []string{redirect},
				Scopes: []string{"openid"}, JWKs: jwks,
			})
			for _, alg := range ecAlgs {
				raw := encryptedRequestObject(t, rpKey, key, alg, map[string]any{
					"iss": rp.ID, "aud": tk.Issuer, "client_id": rp.ID, "jti": alg,
					"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
					"response_type": "code", "redirect_uri": redirect, "scope": "openid",
					"state": "s", "nonce": "n",
					"code_challenge":        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
					"code_challenge_method": "S256",
				})
				q := url.Values{
					"client_id": {rp.ID}, "response_type": {"code"}, "scope": {"openid"}, "request": {raw},
				}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
					tk.Server.URL+"/oidc/auth?"+q.Encode(), http.NoBody)
				if err != nil {
					t.Fatalf("NewRequestWithContext: %v", err)
				}
				got, err := tk.HTTPClient(nil).Do(req)
				if err != nil {
					t.Fatalf("GET /authorize: %v", err)
				}
				_ = got.Body.Close()
				if started, want := got.StatusCode == http.StatusFound, slices.Contains(tc.advertised, alg); started != want {
					t.Errorf("%s: /authorize status=%d, want the sign-in to start: %t", alg, got.StatusCode, want)
				}
			}
		})
	}
}

// encryptedRequestObject signs claims with signKey and encrypts the result to
// the public key recipient under alg.
func encryptedRequestObject(
	t *testing.T, signKey *ecdsa.PrivateKey, recipient josev4.JSONWebKey, alg string, claims map[string]any,
) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: signKey},
		(&josev4.SignerOptions{}).WithHeader("kid", "rp-sig"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	inner, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("CompactSerialize JWS: %v", err)
	}
	enc, err := josev4.NewEncrypter(josev4.A256GCM,
		josev4.Recipient{Algorithm: josev4.KeyAlgorithm(alg), Key: recipient.Key, KeyID: recipient.KeyID},
		(&josev4.EncrypterOptions{}).WithContentType("JWT"))
	if err != nil {
		t.Fatalf("NewEncrypter: %v", err)
	}
	jwe, err := enc.Encrypt([]byte(inner))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	raw, err := jwe.CompactSerialize()
	if err != nil {
		t.Fatalf("CompactSerialize JWE: %v", err)
	}
	return raw
}
