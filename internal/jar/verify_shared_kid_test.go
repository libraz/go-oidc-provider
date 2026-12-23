package jar_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"
)

// TestVerify_PicksTheKeyTypeTheAlgNeedsUnderASharedKID pins that keys of
// different types may share a kid (RFC 7517 §4.5): the object's alg, not the
// order of the set, decides which one verifies it.
func TestVerify_PicksTheKeyTypeTheAlgNeedsUnderASharedKID(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ecJWK := josev4.JSONWebKey{Key: &ec.PublicKey, KeyID: "shared"}
	rsaJWK := josev4.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "shared"}
	raw := signClaims(t, ec, "shared", happyClaims(now), josev4.ES256)

	for name, set := range map[string][]josev4.JSONWebKey{
		"RSA key first": {rsaJWK, ecJWK},
		"EC key first":  {ecJWK, rsaJWK},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := newTestVerifier(t, now, &josev4.JSONWebKeySet{Keys: set})
			if _, err := v.Verify(context.Background(), raw, testClientID, newClient()); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}
