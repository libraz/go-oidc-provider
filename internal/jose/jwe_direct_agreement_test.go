package jose_test

import (
	"crypto/elliptic"
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// TestDecrypt_DirectAgreementCarriesNoEncryptedKey pins RFC 7516 §5.2: with
// ECDH-ES the agreed key encrypts the content itself, so the encrypted-key
// segment must be empty. Key wrapping still needs it.
func TestDecrypt_DirectAgreementCarriesNoEncryptedKey(t *testing.T) {
	t.Parallel()

	key := mustECKey(t, elliptic.P256())
	resolver := singleKeyResolver{kid: "k1", key: key}
	for _, tc := range []struct {
		name string
		alg  jose.JWEAlg
		edit func(segment string) string
		want error
	}{
		{"ECDH-ES, empty", jose.JWEAlgECDHES, func(s string) string { return s }, nil},
		{"ECDH-ES, filled", jose.JWEAlgECDHES, func(string) string { return "ZXh0cmE" }, jose.ErrJWEMalformed},
		{"ECDH-ES+A256KW, wrapped key", jose.JWEAlgECDHESA256KW, func(s string) string { return s }, nil},
		{"ECDH-ES+A256KW, empty", jose.JWEAlgECDHESA256KW, func(string) string { return "" }, jose.ErrJWEDecryptFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, err := jose.EncryptNestedJWT("a.b.c", jose.EncryptionRecipient{
				Alg: tc.alg, Enc: jose.JWEEncA256GCM, KeyID: "k1", Key: &key.PublicKey,
			})
			if err != nil {
				t.Fatalf("EncryptNestedJWT: %v", err)
			}
			parts := strings.Split(raw, ".")
			parts[1] = tc.edit(parts[1])
			if _, err := jose.Decrypt(strings.Join(parts, "."), resolver); !errors.Is(err, tc.want) {
				t.Fatalf("err=%v want %v", err, tc.want)
			}
		})
	}
}
