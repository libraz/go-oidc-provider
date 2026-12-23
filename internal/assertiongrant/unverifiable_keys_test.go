package assertiongrant_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/assertiongrant"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
)

// An issuer whose only key is one of these verifies no assertion, whatever
// allowed alg its holder signs with and whether or not the header names the key.
func TestVerify_SoleKeyThatVerifiesNothing(t *testing.T) {
	t.Parallel()

	p256 := newKey(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384: %v", err)
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // the refused key size is the subject of the test.
	if err != nil {
		t.Fatalf("generate RSA: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA: %v", err)
	}
	cases := map[string]struct {
		key  crypto.Signer
		alg  string // the JWK's "alg" member
		sign []string
		want bool
	}{
		"P-256 without alg":    {key: p256, sign: []string{"ES256"}, want: true},
		"RSA 2048 without alg": {key: rsaKey, sign: []string{"RS256", "PS256"}, want: true},
		"P-384":                {key: p384, sign: []string{"ES256", "ES384"}},
		"RSA 1024":             {key: weak, sign: []string{"RS256", "PS256"}},
		"alg ECDH-ES":          {key: p256, alg: "ECDH-ES", sign: []string{"ES256"}},
		"alg RS256 on EC":      {key: p256, alg: "RS256", sign: []string{"ES256", "RS256"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			jwks, err := json.Marshal(josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{
				{Key: tc.key.Public(), KeyID: issuerKID, Algorithm: tc.alg},
			}})
			if err != nil {
				t.Fatalf("marshal jwks: %v", err)
			}
			f := newFixtureWith(t, p256, rpjwks.New(rpjwks.Config{Clock: fixedClock{testNow}}), []assertiongrant.Issuer{{
				Issuer: plainIss, JWKS: jwks, Profile: assertiongrant.ProfileJWT,
			}})
			for _, alg := range tc.sign {
				for _, kid := range []string{issuerKID, ""} {
					header := map[string]string{"alg": alg}
					if kid != "" {
						header["kid"] = kid
					}
					raw := signCompact(t, tc.key, alg, header, baseAssertion(assertiongrant.ProfileJWT, p256).claims)
					_, err := f.verifier.Verify(t.Context(), raw, baseClient())
					if (err == nil) != tc.want {
						t.Errorf("alg %s, kid %q: err = %v, want accepted = %t", alg, kid, err, tc.want)
					}
				}
			}
		})
	}
}

// signCompact signs by hand: a signing library refuses the mismatched pairs.
func signCompact(t *testing.T, key crypto.Signer, alg string, header map[string]string, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	hash := crypto.SHA256
	if alg == "ES384" {
		hash = crypto.SHA384
	}
	d := hash.New()
	d.Write([]byte(input))
	digest := d.Sum(nil)
	var sig []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, k, digest)
		if err == nil {
			size := (k.Curve.Params().BitSize + 7) / 8
			sig = append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
		}
	case *rsa.PrivateKey:
		if alg == "PS256" {
			sig, err = rsa.SignPSS(rand.Reader, k, hash, digest, &rsa.PSSOptions{SaltLength: sha256.Size})
		} else {
			sig, err = rsa.SignPKCS1v15(rand.Reader, k, hash, digest)
		}
	}
	if err != nil {
		t.Fatalf("sign %s: %v", alg, err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}
