package testkit_test

import (
	"crypto"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// externalKey hides the concrete type of a key, as a KMS or HSM wrapper does.
type externalKey struct{ crypto.Signer }

// TestProvider_SignedJWTWithExternalKey pins that SignedJWT works with a
// signing key it knows only as a crypto.Signer.
func TestProvider_SignedJWTWithExternalKey(t *testing.T) {
	t.Parallel()
	for _, alg := range []op.SigningAlgorithm{op.AlgES256, op.AlgRS256} {
		tk := testkit.NewProvider(t, testkit.WithSigningAlgorithm(alg))
		tk.SigningKey.Signer = externalKey{tk.SigningKey.Signer}
		compact, err := tk.SignedJWT(map[string]any{"sub": "s"})
		if err != nil {
			t.Errorf("%s: SignedJWT: %v", alg, err)
			continue
		}
		signed, err := josev4.ParseSignedCompact(compact, []josev4.SignatureAlgorithm{josev4.SignatureAlgorithm(alg)})
		if err != nil {
			t.Errorf("%s: parse: %v", alg, err)
			continue
		}
		if _, err := signed.Verify(tk.SigningKey.Signer.Public()); err != nil {
			t.Errorf("%s: verify: %v", alg, err)
		}
	}
}
