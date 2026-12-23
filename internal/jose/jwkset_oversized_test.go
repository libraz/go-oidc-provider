package jose_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// TestDecodeJWKSet_DropsOversizedRSAKey pins that an RSA member above 4096
// bits never becomes a verification key, whose cost would grow with a
// modulus the document's author chooses.
//
// Tracks: CVE-2026-137560 — an RSA key of unbounded modulus size turned
// signature verification into a CPU sink.
func TestDecodeJWKSet_DropsOversizedRSAKey(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		bits int
		want error
	}{
		{bits: 4096},
		{bits: 4104, want: jose.ErrNoUsableJWK},
		{bits: 65536, want: jose.ErrNoUsableJWK},
	} {
		n := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xFF}, tc.bits/8))
		set, _, err := jose.DecodeJWKSet(fmt.Appendf(nil, `{"keys":[{"kty":"RSA","kid":"k","e":"AQAB","n":%q}]}`, n))
		if !errors.Is(err, tc.want) {
			t.Errorf("%d bits: err = %v, want %v", tc.bits, err, tc.want)
		}
		if tc.want == nil && (set == nil || len(set.Keys) != 1) {
			t.Errorf("%d bits: set = %v, want one key", tc.bits, set)
		}
	}
}

// TestDecodeJWKSet_DropsRSAPrivateKeyWithoutPrimes pins that an RSA member
// with "d" but no prime factors is refused as it stands. The key is a valid
// one, so only the absent members can be the reason.
//
// Tracks: GHSA-7wgf-r6fq-5h3c — recovering the primes from "n", "e" and "d"
// let a crafted key spend CPU time at import.
func TestDecodeJWKSet_DropsRSAPrivateKeyWithoutPrimes(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	member := fmt.Sprintf(`"kty":"RSA","kid":"k","e":"AQAB","n":%q,"d":%q`, b64(key.N.Bytes()), b64(key.D.Bytes()))
	primes := fmt.Sprintf(`,"p":%q,"q":%q`, b64(key.Primes[0].Bytes()), b64(key.Primes[1].Bytes()))

	if _, _, err := jose.DecodeJWKSet([]byte(`{"keys":[{` + member + primes + `}]}`)); err != nil {
		t.Fatalf("with primes: %v", err)
	}
	if _, _, err := jose.DecodeJWKSet([]byte(`{"keys":[{` + member + `}]}`)); !errors.Is(err, jose.ErrNoUsableJWK) {
		t.Errorf("without primes: err = %v, want ErrNoUsableJWK", err)
	}
}
