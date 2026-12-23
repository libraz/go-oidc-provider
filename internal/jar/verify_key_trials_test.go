package jar_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jar"
	"github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestVerify_TriesABoundedNumberOfCandidateKeys pins the candidate rule the
// request object shares with every other client-signed JWT: several keys may
// fit, as they do while a client rotates, and the trials stop at
// [jose.MaxKidlessTrialKeys].
func TestVerify_TriesABoundedNumberOfCandidateKeys(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name       string
		candidates int
		want       error
	}{
		{"second of two signs", 2, nil},
		{"last within the bound signs", jose.MaxKidlessTrialKeys, nil},
		{"first beyond the bound signs", jose.MaxKidlessTrialKeys + 1, jar.ErrSigInvalid},
	} {
		for name, kid := range map[string]string{"no kid": "", "shared kid": testKID} {
			t.Run(tc.name+", "+name, func(t *testing.T) {
				t.Parallel()
				keys, signer := ecKeyset(t, tc.candidates, kid)
				raw := signClaims(t, signer, kid, happyClaims(now), josev4.ES256)
				_, err := newTestVerifier(t, now, keys).Verify(context.Background(), raw, testClientID, newClient())
				if !errors.Is(err, tc.want) {
					t.Fatalf("err=%v want %v", err, tc.want)
				}
			})
		}
	}
}

// TestVerify_JWKSRotationRecovery_WithoutKID pins that an object naming no
// key gets the same single refetch as one whose kid is absent.
func TestVerify_JWKSRotationRecovery_WithoutKID(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	stale, _ := ecKeyset(t, 1, "")
	fresh, signer := ecKeyset(t, 2, "")
	res := &rotatingResolver{stale: stale, fresh: fresh}
	v, err := jar.NewVerifier(jar.VerifierConfig{
		Issuer:          testIssuer,
		Resolver:        res,
		Clock:           fakeClock{now: now},
		AllowMissingNbf: true,
		AllowMissingJTI: true,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	raw := signClaims(t, signer, "", happyClaims(now), josev4.ES256)
	client := &store.Client{ID: testClientID, JWKsURI: "https://rp.example.com/jwks"}
	if _, err := v.Verify(context.Background(), raw, testClientID, client); err != nil {
		t.Fatalf("Verify after rotation: %v", err)
	}
	if res.freshCalls != 1 {
		t.Errorf("freshCalls=%d want exactly 1 forced refetch", res.freshCalls)
	}
}

// ecKeyset returns n P-256 keys published under kid and the last one's
// private half.
func ecKeyset(t *testing.T, n int, kid string) (*josev4.JSONWebKeySet, *ecdsa.PrivateKey) {
	t.Helper()
	set := &josev4.JSONWebKeySet{}
	var last *ecdsa.PrivateKey
	for range n {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		set.Keys = append(set.Keys, josev4.JSONWebKey{Key: &priv.PublicKey, KeyID: kid})
		last = priv
	}
	return set, last
}
