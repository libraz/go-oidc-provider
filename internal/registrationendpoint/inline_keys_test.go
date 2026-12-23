package registrationendpoint_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

const inlineKeysDocumentURL = "https://app.example.com/client.json"

// handOver registers jwks as an operator's static client does.
func handOver(jwks, authMethod string) error {
	return registrationendpoint.ValidateStaticClient(store.Client{
		ID: "static", RedirectURIs: []string{keyOpsRedirect},
		GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
		TokenEndpointAuthMethod: authMethod, JWKs: []byte(jwks),
		PublicClient: authMethod == op.AuthNone.String(),
		Source:       store.ClientSourceStatic,
	}, registrationendpoint.StaticClientValidationOptions{
		AllowedGrantTypes:    []string{"authorization_code"},
		AllowedResponseTypes: []string{"code"},
	})
}

// fetchDocument reads jwks out of a client metadata document.
func fetchDocument(tb testing.TB, jwks string) (*store.Client, error) {
	tb.Helper()
	raw, err := json.Marshal(map[string]any{
		"client_id": inlineKeysDocumentURL, "redirect_uris": []string{"http://127.0.0.1:3000/callback"},
		"token_endpoint_auth_method": op.AuthPrivateKeyJWT, "jwks": json.RawMessage(jwks),
	})
	if err != nil {
		tb.Fatalf("marshal the document: %v", err)
	}
	return registrationendpoint.ValidateClientMetadataDocument(raw, inlineKeysDocumentURL, registrationendpoint.MetadataDocumentOptions{})
}

func marshalJWK(tb testing.TB, key josev4.JSONWebKey) string {
	tb.Helper()
	raw, err := json.Marshal(key)
	if err != nil {
		tb.Fatalf("marshal the key: %v", err)
	}
	return string(raw)
}

func newECKey(tb testing.TB, curve elliptic.Curve) *ecdsa.PrivateKey {
	tb.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return key
}

func requireVerifies(tb testing.TB, jwks []byte, key *ecdsa.PrivateKey) {
	tb.Helper()
	signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: key}, nil)
	if err != nil {
		tb.Fatal(err)
	}
	signed, err := signer.Sign([]byte("assertion"))
	if err != nil {
		tb.Fatal(err)
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		tb.Fatal(err)
	}
	assertion, err := josev4.ParseSignedCompact(compact, []josev4.SignatureAlgorithm{josev4.ES256})
	if err != nil {
		tb.Fatal(err)
	}
	keys, err := rpjwks.ParseKeySet(jwks)
	if err != nil {
		tb.Fatalf("read the client's keys: %v", err)
	}
	if _, err := rpjwks.VerifySignature(assertion, keys); err != nil {
		tb.Errorf("the usable key does not verify the client: %v", err)
	}
}

// TestInlineJWKS_BothPolicies puts each key next to a usable one and alone.
// A key the OP understands and cannot use refuses a set handed over and is
// skipped in a fetched one; a key meant for another server is skipped in both.
func TestInlineJWKS_BothPolicies(t *testing.T) {
	t.Parallel()
	usable := newECKey(t, elliptic.P256())
	good := marshalJWK(t, josev4.JSONWebKey{Key: usable.Public(), KeyID: "usable", Use: "sig", Algorithm: "ES256"})
	p384 := newECKey(t, elliptic.P384())
	strongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	strong := &strongKey.PublicKey
	weak := &rsa.PublicKey{N: new(big.Int).SetBit(big.NewInt(1), 1023, 1), E: 65537}

	const refused, ignored = true, false
	for name, tc := range map[string]struct {
		key           string
		handedRefused bool
	}{
		"RSA under 2048 bits":     {marshalJWK(t, josev4.JSONWebKey{Key: weak, KeyID: "k"}), refused},
		"unknown use":             {`{` + ecMembers + `,"kid":"k","use":"tls"}`, refused},
		"alg of another key type": {`{` + ecMembers + `,"kid":"k","alg":"RS256"}`, refused},
		"unknown alg":             {`{` + ecMembers + `,"kid":"k","alg":"ES999"}`, refused},
		"JWE alg with use sig":    {`{` + ecMembers + `,"kid":"k","use":"sig","alg":"ECDH-ES"}`, refused},
		"JWS alg with use enc":    {`{` + ecMembers + `,"kid":"k","use":"enc","alg":"ES256"}`, refused},
		"JWE alg of another type": {`{` + ecMembers + `,"kid":"k","use":"enc","alg":"RSA-OAEP-256"}`, refused},
		"key_ops without verify":  {`{` + ecMembers + `,"kid":"k","key_ops":["sign"]}`, refused},
		"private EC key":          {marshalJWK(t, josev4.JSONWebKey{Key: newECKey(t, elliptic.P256()), KeyID: "k"}), refused},
		"symmetric key":           {`{"kty":"oct","kid":"k","k":"AAAA"}`, refused},
		"P-384 for signing":       {marshalJWK(t, josev4.JSONWebKey{Key: p384.Public(), KeyID: "k", Use: "sig"}), ignored},
		"P-384 with ES384":        {marshalJWK(t, josev4.JSONWebKey{Key: p384.Public(), KeyID: "k", Algorithm: "ES384"}), ignored},
		"RS384 on RSA":            {marshalJWK(t, josev4.JSONWebKey{Key: strong, KeyID: "k", Use: "sig", Algorithm: "RS384"}), ignored},
		"PS512 on RSA":            {marshalJWK(t, josev4.JSONWebKey{Key: strong, KeyID: "k", Algorithm: "PS512"}), ignored},
		"RSA-OAEP with use enc":   {marshalJWK(t, josev4.JSONWebKey{Key: strong, KeyID: "k", Use: "enc", Algorithm: "RSA-OAEP"}), ignored},
		"ECDH-ES+A192KW":          {`{` + ecMembers + `,"kid":"k","alg":"ECDH-ES+A192KW"}`, ignored},
		"RS384 with use enc":      {marshalJWK(t, josev4.JSONWebKey{Key: strong, KeyID: "k", Use: "enc", Algorithm: "RS384"}), refused},
		"RSA-OAEP with use sig":   {marshalJWK(t, josev4.JSONWebKey{Key: strong, KeyID: "k", Use: "sig", Algorithm: "RSA-OAEP"}), refused},
		"RSA-OAEP on EC":          {`{` + ecMembers + `,"kid":"k","alg":"RSA-OAEP"}`, refused},
		"ES384 on P-256":          {`{` + ecMembers + `,"kid":"k","alg":"ES384"}`, refused},
		"HS256":                   {`{` + ecMembers + `,"kid":"k","alg":"HS256"}`, refused},
		"curve not decoded":       {`{"kty":"EC","crv":"secp256k1","kid":"k","x":"AAAA","y":"AAAA"}`, ignored},
		"unknown key type":        {`{"kty":"XYZ","kid":"k","pub":"AAAA"}`, ignored},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := handOver(keySet(good, tc.key), op.AuthPrivateKeyJWT.String())
			if (err != nil) != tc.handedRefused {
				t.Errorf("handed over beside a usable key: err = %v, want refused = %t", err, tc.handedRefused)
			}
			if err != nil && strings.Contains(err.Error(), "kid ") && !strings.Contains(err.Error(), "kid k") {
				t.Errorf("err = %v does not name the key", err)
			}
			client, err := fetchDocument(t, keySet(tc.key, good))
			if err != nil {
				t.Errorf("fetched beside a usable key: %v", err)
			} else {
				requireVerifies(t, client.JWKs, usable)
			}
			if err := handOver(keySet(tc.key), op.AuthPrivateKeyJWT.String()); err == nil {
				t.Error("handed over alone: accepted")
			}
			if _, err := fetchDocument(t, keySet(tc.key)); err == nil {
				t.Error("fetched alone: accepted")
			}
		})
	}
}

// TestInlineJWKS_P384WithoutPurpose pins that a P-384 key declaring neither
// use nor alg stays registrable for encrypted responses, but does not stand in
// for the signing key private_key_jwt needs.
func TestInlineJWKS_P384WithoutPurpose(t *testing.T) {
	t.Parallel()
	jwks := keySet(marshalJWK(t, josev4.JSONWebKey{Key: newECKey(t, elliptic.P384()).Public(), KeyID: "k"}))
	if err := handOver(jwks, op.AuthNone.String()); err != nil {
		t.Errorf("a client that signs nothing: %v", err)
	}
	if err := handOver(jwks, op.AuthPrivateKeyJWT.String()); err == nil {
		t.Error("a private_key_jwt client with no key it can authenticate with was accepted")
	}
}

// TestInlineJWKS_PrivateKeyRefusalSaysSo pins that a private key handed over
// is not reported as a syntax error.
func TestInlineJWKS_PrivateKeyRefusalSaysSo(t *testing.T) {
	t.Parallel()
	private := marshalJWK(t, josev4.JSONWebKey{Key: newECKey(t, elliptic.P256()), KeyID: "k"})
	err := handOver(keySet(private), op.AuthPrivateKeyJWT.String())
	if err == nil || !strings.Contains(err.Error(), "public asymmetric keys only") {
		t.Errorf("err = %v, want it to ask for public keys", err)
	}
}

// TestInlineJWKS_RepeatedMemberIsRefused pins that a set handed over with a
// member named twice is refused, since the kept bytes would hold both.
func TestInlineJWKS_RepeatedMemberIsRefused(t *testing.T) {
	t.Parallel()
	public := marshalJWK(t, josev4.JSONWebKey{Key: newECKey(t, elliptic.P256()).Public(), KeyID: "k"})
	jwks := `{"keys":[{"kty":"oct","k":"c2VjcmV0"}],"keys":[` + public + `]}`
	err := handOver(jwks, op.AuthPrivateKeyJWT.String())
	if err == nil || !strings.Contains(err.Error(), "names a member twice") {
		t.Errorf("err = %v, want it to name the repeated member", err)
	}
}
