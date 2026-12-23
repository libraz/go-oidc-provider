package jose_test

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// mustRSAKeyB is the [testing.TB]-shaped sibling of mustRSAKey. The
// fuzz harness needs to mint a key during f.Setup-equivalent code
// where only [*testing.F] is available; the helper exists so the
// production-test key path stays untouched.
func mustRSAKeyB(tb testing.TB) *rsa.PrivateKey {
	tb.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("rsa.GenerateKey: %v", err)
	}
	return k
}

// FuzzJWENestedDecrypt drives [jose.Decrypt] with mutations of a valid JWE.
// Input arrives from untrusted relying parties, so it must never panic, and
// an error must never come with plaintext.
func FuzzJWENestedDecrypt(f *testing.F) {
	rsaKey := mustRSAKeyB(f)
	resolver := singleKeyResolver{kid: "k1", key: rsaKey}

	out, err := jose.EncryptNestedJWT("leaf", jose.EncryptionRecipient{
		Alg:   jose.JWEAlgRSAOAEP256,
		Enc:   jose.JWEEncA256GCM,
		KeyID: "k1",
		Key:   &rsaKey.PublicKey,
	})
	if err != nil {
		f.Fatalf("seed Encrypt: %v", err)
	}
	f.Add(out)
	f.Add("")
	f.Add("not.a.jwe")
	f.Add("a.b.c.d.e") // 5-segment but malformed JWE
	f.Add(strings.Repeat("a.", 10))

	f.Fuzz(func(t *testing.T, raw string) {
		t.Parallel()
		got, derr := jose.Decrypt(raw, resolver)
		if derr != nil && len(got.Plaintext) != 0 {
			t.Fatalf("error path leaked plaintext: %d bytes, err=%v", len(got.Plaintext), derr)
		}
	})
}
