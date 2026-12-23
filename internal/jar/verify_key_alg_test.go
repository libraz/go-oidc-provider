package jar_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jar"
)

// TestVerify_HoldsKeyToItsDeclaredAlg pins RFC 8725 §3.1 on the client
// keyset: a JWK whose "alg" names one algorithm does not verify a request
// object signed with another, with or without a kid. A JWK that declares
// none stays usable for any allowed algorithm the key fits.
func TestVerify_HoldsKeyToItsDeclaredAlg(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	for _, tc := range []struct {
		name     string
		declared josev4.SignatureAlgorithm
		signed   josev4.SignatureAlgorithm
		want     error
	}{
		{"declared PS256, signed RS256", josev4.PS256, josev4.RS256, jar.ErrNoMatchingJWK},
		{"declared RS256, signed PS256", josev4.RS256, josev4.PS256, jar.ErrNoMatchingJWK},
		{"declared PS256, signed PS256", josev4.PS256, josev4.PS256, nil},
		{"undeclared, signed RS256", "", josev4.RS256, nil},
	} {
		for _, kid := range []string{testKID, ""} {
			t.Run(tc.name+", kid="+kid, func(t *testing.T) {
				t.Parallel()
				raw := signClaims(t, priv, kid, happyClaims(now), tc.signed)
				keys := &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
					Key: &priv.PublicKey, KeyID: kid, Algorithm: string(tc.declared), Use: "sig",
				}}}
				_, err := newTestVerifier(t, now, keys).Verify(context.Background(), raw, testClientID, newClient())
				if !errors.Is(err, tc.want) {
					t.Fatalf("err=%v want %v", err, tc.want)
				}
			})
		}
	}
}
