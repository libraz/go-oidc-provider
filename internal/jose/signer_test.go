package jose_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// externalKey hides the concrete type of a key, as a KMS or HSM wrapper does.
type externalKey struct{ crypto.Signer }

// brokenKey answers every signature request with out and err.
type brokenKey struct {
	crypto.Signer
	out []byte
	err error
}

func (k brokenKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return k.out, k.err }

func signingKeys(tb testing.TB) (ec, rs, ed crypto.Signer) {
	tb.Helper()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	rsKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return ecKey, rsKey, edKey
}

// TestSignCompact_KeyReachedThroughSignerOnly pins that a key signs the same
// way whether or not its concrete type is visible.
func TestSignCompact_KeyReachedThroughSignerOnly(t *testing.T) {
	t.Parallel()
	ec, rs, ed := signingKeys(t)
	for _, tc := range []struct {
		alg jose.Algorithm
		key crypto.Signer
	}{{jose.AlgES256, ec}, {jose.AlgRS256, rs}, {jose.AlgPS256, rs}, {jose.AlgEdDSA, ed}} {
		for name, key := range map[string]crypto.Signer{"in memory": tc.key, "external": externalKey{tc.key}} {
			t.Run(string(tc.alg)+"/"+name, func(t *testing.T) {
				t.Parallel()
				compact, err := jose.SignCompact(key, tc.alg, "k1", map[string]any{"sub": "s"})
				if err != nil {
					t.Fatalf("SignCompact: %v", err)
				}
				signed, err := josev4.ParseSignedCompact(compact, []josev4.SignatureAlgorithm{josev4.SignatureAlgorithm(tc.alg)})
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				if kid := signed.Signatures[0].Protected.KeyID; kid != "k1" {
					t.Errorf("kid = %q, want k1", kid)
				}
				if payload, err := signed.Verify(tc.key.Public()); err != nil || string(payload) != `{"sub":"s"}` {
					t.Errorf("payload = %s, err = %v", payload, err)
				}
				if err := jose.ProveSigner(key, tc.alg); err != nil {
					t.Errorf("ProveSigner: %v", err)
				}
			})
		}
	}
}

// TestSignCompact_FaultySigner pins that a signer that fails or returns
// something else than a signature is an error, never a panic or a token.
func TestSignCompact_FaultySigner(t *testing.T) {
	t.Parallel()
	ec, rs, ed := signingKeys(t)
	der := func(r, s *big.Int) []byte {
		raw, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	one, wide := big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), 256)
	denied := errors.New("access denied")
	for name, tc := range map[string]struct {
		alg jose.Algorithm
		key brokenKey
	}{
		"error":             {jose.AlgES256, brokenKey{ec, nil, denied}},
		"nothing":           {jose.AlgES256, brokenKey{ec, nil, nil}},
		"not ASN.1":         {jose.AlgES256, brokenKey{ec, make([]byte, 64), nil}},
		"R over 32 bytes":   {jose.AlgES256, brokenKey{ec, der(wide, one), nil}},
		"S over 32 bytes":   {jose.AlgES256, brokenKey{ec, der(one, wide), nil}},
		"negative R":        {jose.AlgES256, brokenKey{ec, der(big.NewInt(-1), one), nil}},
		"trailing bytes":    {jose.AlgES256, brokenKey{ec, append(der(one, one), 0), nil}},
		"short RSA":         {jose.AlgRS256, brokenKey{rs, make([]byte, 255), nil}},
		"short PSS":         {jose.AlgPS256, brokenKey{rs, nil, nil}},
		"over-long Ed25519": {jose.AlgEdDSA, brokenKey{ed, make([]byte, 65), nil}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			compact, err := jose.SignCompact(tc.key, tc.alg, "k1", map[string]any{})
			if !errors.Is(err, jose.ErrSignerFailed) || compact != "" {
				t.Errorf("compact = %q, err = %v, want ErrSignerFailed", compact, err)
			}
			if tc.key.err != nil && !errors.Is(err, tc.key.err) {
				t.Errorf("err = %v does not carry the signer's own error", err)
			}
		})
	}
}

// TestProveSigner_WrongKey pins that a well-formed signature by another key
// than Public names is not proof.
func TestProveSigner_WrongKey(t *testing.T) {
	t.Parallel()
	ec, rs, _ := signingKeys(t)
	for alg, tc := range map[jose.Algorithm]brokenKey{
		jose.AlgES256: {Signer: ec, out: mustDER(t)},
		jose.AlgRS256: {Signer: rs, out: make([]byte, 256)},
	} {
		if err := jose.ProveSigner(tc, alg); !errors.Is(err, jose.ErrSignerFailed) {
			t.Errorf("%s: err = %v, want ErrSignerFailed", alg, err)
		}
	}
}

func mustDER(tb testing.TB) []byte {
	tb.Helper()
	raw, err := asn1.Marshal(struct{ R, S *big.Int }{big.NewInt(1), big.NewInt(1)})
	if err != nil {
		tb.Fatal(err)
	}
	return raw
}
