package op_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
)

// An error about the issuer or the signing keys starts with the option that
// supplied the value.
func TestNew_IssuerAndKeysetErrorsNameTheirOption(t *testing.T) {
	t.Parallel()
	newKey := func(curve elliptic.Curve) *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	p256, p384 := newKey(elliptic.P256()), newKey(elliptic.P384())
	for name, tc := range map[string]struct {
		opt  op.Option
		want string
	}{
		"issuer with a query":  {op.WithIssuer("https://idp.example.com?a=b"), `WithIssuer: issuer "https://idp.example.com?a=b": `},
		"key without an ID":    {op.WithKeyset(op.Keyset{{Signer: p256}}), "WithKeyset: keyset entry 0 "},
		"key without a signer": {op.WithKeyset(op.Keyset{{KeyID: "k"}}), "WithKeyset: keyset entry k "},
		"duplicate key ID":     {op.WithKeyset(op.Keyset{{KeyID: "k", Signer: p256}, {KeyID: "k", Signer: p256}}), "WithKeyset: duplicate KeyID k"},
		"active key of another type": {
			op.WithKeyset(op.Keyset{{KeyID: "k", Signer: p384}}), "WithKeyset: keyset entry k is ECDSA P-384; the OP signs with ES256",
		},
		"retired active key": {
			op.WithKeyset(op.Keyset{{KeyID: "k", Signer: p256, NotAfter: time.Unix(1, 0)}}), "WithKeyset: active keyset entry k ",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := op.New(append(validBaseOptsWithInmem(t), tc.opt)...)
			if err == nil {
				t.Fatal("op.New accepted the option")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}
