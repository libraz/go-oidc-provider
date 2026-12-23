package jose_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// TestDecrypt_HeaderMemberNamesAreExactAndUnique pins that a case-variant
// or repeated header member cannot stand in for the one the decryption uses: the policy
// has to judge the same "alg" and "enc" go-jose acts on.
func TestDecrypt_HeaderMemberNamesAreExactAndUnique(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	for name, tc := range map[string]struct {
		header string
		policy jose.JWEPolicy
		want   error
	}{
		"enc": {
			header: `{"alg":"RSA-OAEP-256","enc":"A128GCM","kid":"k1","Enc":"A256GCM"}`,
			policy: jose.JWEPolicy{Encs: []jose.JWEEnc{jose.JWEEncA256GCM}},
			want:   jose.ErrJWEEncNotAllowed,
		},
		"alg": {
			header: `{"alg":"RSA-OAEP-256","enc":"A128GCM","kid":"k1","ALG":"ECDH-ES"}`,
			policy: jose.JWEPolicy{Algs: []jose.JWEAlg{jose.JWEAlgECDHES}},
			want:   jose.ErrJWEAlgNotAllowed,
		},
		"repeated enc": {
			header: `{"alg":"RSA-OAEP-256","enc":"A256GCM","enc":"A128GCM","kid":"k1"}`,
			want:   jose.ErrJWEMalformed,
		},
		"control": {header: `{"alg":"RSA-OAEP-256","enc":"A128GCM","kid":"k1"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw := sealA128GCM(t, &key.PublicKey, tc.header, "payload")
			_, err := jose.Decrypt(raw, policyResolver{kid: "k1", key: key, policy: tc.policy})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Decrypt err=%v want %v", err, tc.want)
			}
		})
	}
}

// sealA128GCM builds an RSA-OAEP-256 / A128GCM compact JWE over a verbatim
// protected header, which the JOSE library's own encrypter would re-serialise.
func sealA128GCM(t *testing.T, pub *rsa.PublicKey, header, plaintext string) string {
	t.Helper()
	cek, iv := make([]byte, 16), make([]byte, 12)
	for _, b := range [][]byte{cek, iv} {
		if _, err := rand.Read(b); err != nil {
			t.Fatalf("rand: %v", err)
		}
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, cek, nil)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	protected := b64([]byte(header))
	sealed := gcm.Seal(nil, iv, []byte(plaintext), []byte(protected)) //nolint:gosec // iv is filled from crypto/rand above.
	body, tag := sealed[:len(plaintext)], sealed[len(plaintext):]
	return strings.Join([]string{protected, b64(wrapped), b64(iv), b64(body), b64(tag)}, ".")
}
