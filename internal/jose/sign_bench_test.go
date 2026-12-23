package jose_test

import (
	"crypto"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

func BenchmarkSignCompact(b *testing.B) {
	ec, rs, _ := signingKeys(b)
	claims := map[string]any{"iss": "https://op.example.com", "sub": "user-1", "exp": 1}
	for _, tc := range []struct {
		alg jose.Algorithm
		key crypto.Signer
	}{{jose.AlgES256, ec}, {jose.AlgRS256, rs}} {
		key, err := jose.PinSigner(tc.key)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(string(tc.alg), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := jose.SignCompact(key, tc.alg, "k1", claims); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
