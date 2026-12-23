package op_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"strings"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/profile"
)

// TestWithJWTBearerGrant_InlineKeysMustVerify pins that an inline issuer key
// set needs a key that verifies under an algorithm the OP accepts, and that a
// key it ignores beside a usable one does no harm.
func TestWithJWTBearerGrant_InlineKeysMustVerify(t *testing.T) {
	t.Parallel()

	ecKey := func(curve elliptic.Curve) crypto.PublicKey {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatalf("generate EC key: %v", err)
		}
		return key.Public()
	}
	rsaKey := func(bits int) crypto.PublicKey {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatalf("generate RSA key: %v", err)
		}
		return key.Public()
	}
	p256, rsa2048 := ecKey(elliptic.P256()), rsaKey(2048)
	jwk := func(key crypto.PublicKey, alg string) string {
		raw, err := json.Marshal(josev4.JSONWebKey{Key: key, KeyID: "k", Algorithm: alg})
		if err != nil {
			t.Fatalf("marshal JWK: %v", err)
		}
		return string(raw)
	}
	fapi := []op.Option{op.WithProfile(profile.FAPI2Baseline), op.WithFeature(feature.DPoP)}

	for name, tc := range map[string]struct {
		keys    string
		opts    []op.Option
		refused bool
	}{
		"P-384":                      {keys: jwk(ecKey(elliptic.P384()), ""), refused: true},
		"RSA 1024":                   {keys: jwk(rsaKey(1024), ""), refused: true},
		"encryption alg":             {keys: jwk(p256, "ECDH-ES"), refused: true},
		"alg of another key type":    {keys: jwk(p256, "RS256"), refused: true},
		"alg the profile leaves out": {keys: jwk(rsa2048, "RS256"), opts: fapi, refused: true},
		"P-256":                      {keys: jwk(p256, "")},
		"RSA 2048":                   {keys: jwk(rsa2048, "RS256")},
		"RSA 2048 under the profile": {keys: jwk(rsa2048, ""), opts: fapi},
		"usable beside unusable":     {keys: jwk(ecKey(elliptic.P384()), "") + "," + jwk(p256, "")},
		"usable beside a symmetric":  {keys: jwk(p256, "") + `,{"kty":"oct","k":"c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := validJWTBearerGrant()
			g.Issuers[0].JWKS = []byte(`{"keys":[` + tc.keys + `]}`)
			_, err := op.New(append(append(validBaseOpts(t), op.WithJWTBearerGrant(g)), tc.opts...)...)
			if !tc.refused {
				if err != nil {
					t.Fatalf("op.New: %v", err)
				}
				return
			}
			if !op.IsServerError(err) || !strings.Contains(err.Error(), "Issuers[0].JWKS must contain a key that can verify a signature") {
				t.Fatalf("err = %v, want a configuration error naming Issuers[0].JWKS", err)
			}
		})
	}
}
