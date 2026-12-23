package keys_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/internal/keys"
)

// TestEncryptionSet_DeclaredAlgBindsDecryption pins RFC 8725 §3.1 on the OP's
// own decryption keys: an entry that declares an alg decrypts that alg only,
// named by kid or tried without one. An entry that declares none decrypts
// every allowed alg its key fits.
func TestEncryptionSet_DeclaredAlgBindsDecryption(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	algs := []jose.JWEAlg{jose.JWEAlgECDHES, jose.JWEAlgECDHESA128KW, jose.JWEAlgECDHESA256KW}
	for _, declared := range append([]jose.JWEAlg{""}, algs...) {
		set, err := keys.NewEncryptionSet([]keys.EncryptionEntry{
			{KeyID: "k1", PrivateKey: priv, Algorithm: declared.String()},
		})
		if err != nil {
			t.Fatalf("NewEncryptionSet: %v", err)
		}
		for _, alg := range algs {
			for _, kid := range []string{"k1", ""} {
				t.Run("declared="+declared.String()+", sent="+alg.String()+", kid="+kid, func(t *testing.T) {
					t.Parallel()
					raw, err := jose.EncryptNestedJWT("a.b.c", jose.EncryptionRecipient{
						Alg: alg, Enc: jose.JWEEncA256GCM, KeyID: kid, Key: &priv.PublicKey,
					})
					if err != nil {
						t.Fatalf("EncryptNestedJWT: %v", err)
					}
					var want error
					if declared != "" && declared != alg {
						want = jose.ErrJWEDecryptFailed
					}
					if _, err := jose.Decrypt(raw, set); !errors.Is(err, want) {
						t.Fatalf("err=%v want %v", err, want)
					}
				})
			}
		}
	}
}
