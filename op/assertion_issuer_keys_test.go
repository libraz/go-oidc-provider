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
// set needs a key that verifies under an algorithm the OP accepts, and holds
// no secret.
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
	const unusable = `Issuers[0].JWKS holds a key the OP cannot use: key "k"`
	fapi := []op.Option{op.WithProfile(profile.FAPI2Baseline), op.WithFeature(feature.DPoP)}

	for name, tc := range map[string]struct {
		keys    string
		opts    []op.Option
		refused bool
		message string // the default names the missing usable key
	}{
		"P-384":                      {keys: jwk(ecKey(elliptic.P384()), ""), refused: true},
		"RSA 1024":                   {keys: jwk(rsaKey(1024), ""), refused: true, message: unusable},
		"encryption alg":             {keys: jwk(p256, "ECDH-ES"), refused: true},
		"alg of another key type":    {keys: jwk(p256, "RS256"), refused: true, message: unusable},
		"alg the profile leaves out": {keys: jwk(rsa2048, "RS256"), opts: fapi, refused: true},
		"P-256":                      {keys: jwk(p256, "")},
		"RSA 2048":                   {keys: jwk(rsa2048, "RS256")},
		"RSA 2048 under the profile": {keys: jwk(rsa2048, ""), opts: fapi},
		"usable beside unusable":     {keys: jwk(ecKey(elliptic.P384()), "") + "," + jwk(p256, "")},
		"P-521":                      {keys: jwk(ecKey(elliptic.P521()), ""), refused: true},
		"keys twice":                 {keys: jwk(p256, "") + `],"keys":[` + jwk(p256, ""), refused: true, message: "duplicate member name"},
		"member of a key twice":      {keys: strings.Replace(jwk(p256, ""), "{", `{"kid":"other",`, 1), refused: true, message: "duplicate member name"},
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
			want := tc.message
			if want == "" {
				want = "Issuers[0].JWKS must contain a key that can verify a signature"
			}
			if !op.IsServerError(err) || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want a configuration error with %q", err, want)
			}
		})
	}
}

// TestWithJWTBearerGrant_InlineUnusableKeyIsNamed pins that a key the OP
// understands and cannot use refuses the set, even beside a usable one.
func TestWithJWTBearerGrant_InlineUnusableKeyIsNamed(t *testing.T) {
	t.Parallel()

	usable, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: the weak key is what the test refuses
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	for name, bad := range map[string]josev4.JSONWebKey{
		"RSA 1024":                {Key: weak.Public()},
		"alg of another key type": {Key: usable.Public(), Algorithm: "RS256"},
		"unknown use":             {Key: usable.Public(), Use: "tls"},
		"use against alg":         {Key: usable.Public(), Use: "enc", Algorithm: "ES256"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			bad.KeyID = "bad-key"
			raw, err := json.Marshal(josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{Key: usable.Public(), KeyID: "good"}, bad}})
			if err != nil {
				t.Fatalf("marshal JWK Set: %v", err)
			}
			g := validJWTBearerGrant()
			g.Issuers[0].JWKS = raw
			_, err = op.New(append(validBaseOpts(t), op.WithJWTBearerGrant(g))...)
			if !op.IsServerError(err) || !strings.Contains(err.Error(), "Issuers[0].JWKS") || !strings.Contains(err.Error(), `"bad-key"`) {
				t.Fatalf("err = %v, want a configuration error naming Issuers[0].JWKS and the key", err)
			}
		})
	}
}
