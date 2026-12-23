package rs_test

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"
)

// TestVerifier_RefetchesKeysForKidlessToken: a token without a kid that no
// held key verifies may have been signed by a key rotated in since.
func TestVerifier_RefetchesKeysForKidlessToken(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	v := f.verifier(t)
	mustVerify(t, v, newRequest(t, "Bearer", f.token(t, nil)))

	rotated := newECKey(t, elliptic.P256())
	f.ks.setKeys(publicJWK(t, rotated, "k2", "ES256"))
	mustVerify(t, v, newRequest(t, "Bearer", signJWS(t, josev4.ES256, rotated, "", "at+jwt", baseClaims())))
}

// TestVerifier_RejectsUndersizedRSAKey: the key-size floor the OP applies to
// client keys holds for the issuer's keys too.
func TestVerifier_RejectsUndersizedRSAKey(t *testing.T) {
	t.Parallel()

	weak, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // weak on purpose: the verifier must refuse it.
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	f := newFixture(t)
	f.ks.setKeys(publicJWK(t, weak, primaryKID, "RS256"))
	raw := signJWS(t, josev4.RS256, weak, primaryKID, "at+jwt", baseClaims())
	_, err = f.verifier(t).Verify(newRequest(t, "Bearer", raw))
	wantError(t, err, http.StatusUnauthorized, "invalid_token")
}
