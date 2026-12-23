package tokens_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/tokens"
)

// externalKey hides the concrete type of a key, as a KMS or HSM wrapper does.
type externalKey struct{ crypto.Signer }

// TestNewSigner_KeyReachedThroughSignerOnly pins that the signer behind every
// OP-issued JWT works with a key it knows only as a crypto.Signer, and derives
// the alg from its public half.
func TestNewSigner_KeyReachedThroughSignerOnly(t *testing.T) {
	t.Parallel()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for alg, key := range map[josev4.SignatureAlgorithm]crypto.Signer{josev4.ES256: ec, josev4.RS256: rs} {
		signer, err := tokens.NewSigner(tokens.SigningKey{Signer: externalKey{key}, KeyID: "k1"}, "at+jwt")
		if err != nil {
			t.Errorf("%s: NewSigner: %v", alg, err)
			continue
		}
		signed, err := signer.Sign([]byte(`{}`))
		if err != nil {
			t.Errorf("%s: Sign: %v", alg, err)
			continue
		}
		compact, err := signed.CompactSerialize()
		if err != nil {
			t.Errorf("%s: serialise: %v", alg, err)
			continue
		}
		parsed, err := josev4.ParseSignedCompact(compact, []josev4.SignatureAlgorithm{alg})
		if err != nil {
			t.Errorf("%s: parse: %v", alg, err)
			continue
		}
		header := parsed.Signatures[0].Protected
		if header.Algorithm != string(alg) || header.KeyID != "k1" || header.ExtraHeaders[josev4.HeaderType] != "at+jwt" {
			t.Errorf("%s: header = %+v", alg, header)
		}
		if _, err := parsed.Verify(key.Public()); err != nil {
			t.Errorf("%s: verify: %v", alg, err)
		}
	}
}
