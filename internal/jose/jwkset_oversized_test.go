package jose_test

import (
	"bytes"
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
