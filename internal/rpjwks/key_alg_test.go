package rpjwks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"
)

// TestVerifySignature_HonoursTheKeysDeclaredAlg pins RFC 8725 §3.1 on the
// peer's side: a JWK that names an algorithm verifies only that algorithm.
func TestVerifySignature_HonoursTheKeysDeclaredAlg(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jws := signedWith(t, key, "k1")
	for _, tc := range []struct {
		alg    string
		wantOK bool
	}{{"", true}, {"ES256", true}, {"ES384", false}, {"ECDH-ES", false}} {
		set := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: tc.alg}}}
		_, err := VerifySignature(jws, set)
		if tc.wantOK && err != nil {
			t.Errorf("alg %q: %v", tc.alg, err)
		}
		if !tc.wantOK && !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("alg %q: err=%v want ErrSignatureInvalid", tc.alg, err)
		}
	}
}
