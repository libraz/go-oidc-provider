package jose_test

import (
	"bytes"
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
		"R is the order":    {jose.AlgES256, brokenKey{ec, der(elliptic.P256().Params().N, one), nil}},
		"R and S of no key": {jose.AlgES256, brokenKey{ec, der(one, one), nil}},
		"RSA of no key":     {jose.AlgRS256, brokenKey{rs, make([]byte, 256), nil}},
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

// TestSignCompact_ThirdInteger pins that a valid R and S followed by another
// element is not taken for an ECDSA signature.
func TestSignCompact_ThirdInteger(t *testing.T) {
	t.Parallel()
	ec, _, _ := signingKeys(t)
	key := funcKey{pub: ec.Public, sign: func(digest []byte, opts crypto.SignerOpts) ([]byte, error) {
		raw, err := ec.Sign(rand.Reader, digest, opts)
		if err != nil {
			return nil, err
		}
		var sig struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(raw, &sig); err != nil {
			return nil, err
		}
		return asn1.Marshal([]*big.Int{sig.R, sig.S, big.NewInt(3)})
	}}
	if _, err := jose.SignCompact(key, jose.AlgES256, "k1", map[string]any{}); !errors.Is(err, jose.ErrSignerFailed) {
		t.Errorf("err = %v, want ErrSignerFailed", err)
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

// funcKey answers with a public key and a signature chosen by the test.
type funcKey struct {
	pub  func() crypto.PublicKey
	sign func([]byte, crypto.SignerOpts) ([]byte, error)
}

func (k funcKey) Public() crypto.PublicKey { return k.pub() }
func (k funcKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.sign(digest, opts)
}

// TestPinnedSigner_KeyReplacedAfterTheTrial pins that a signature by another
// key than the one first presented is an error, whether or not Public follows,
// and that Public is not read again.
func TestPinnedSigner_KeyReplacedAfterTheTrial(t *testing.T) {
	t.Parallel()
	ec, rs, _ := signingKeys(t)
	otherEC, otherRS, _ := signingKeys(t)
	for _, tc := range []struct {
		alg         jose.Algorithm
		first, then crypto.Signer
	}{{jose.AlgES256, ec, otherEC}, {jose.AlgRS256, rs, otherRS}, {jose.AlgPS256, rs, otherRS}} {
		current, reads := tc.first, 0
		key, err := jose.PinSigner(funcKey{
			pub: func() crypto.PublicKey { reads++; return current.Public() },
			sign: func(digest []byte, opts crypto.SignerOpts) ([]byte, error) {
				return current.Sign(rand.Reader, digest, opts)
			},
		})
		if err != nil {
			t.Fatalf("%s: PinSigner: %v", tc.alg, err)
		}
		if err := jose.ProveSigner(key, tc.alg); err != nil {
			t.Fatalf("%s: ProveSigner: %v", tc.alg, err)
		}
		current = tc.then
		if out, err := jose.SignCompact(key, tc.alg, "k1", map[string]any{}); !errors.Is(err, jose.ErrSignerFailed) || out != "" {
			t.Errorf("%s: compact = %q, err = %v, want ErrSignerFailed", tc.alg, out, err)
		}
		if reads != 1 {
			t.Errorf("%s: Public was read %d times, want once", tc.alg, reads)
		}
	}
}

// TestPinSigner_CopiesThePublicKey pins that a key changed in place behind the
// pointer Public returned does not move the pinned one.
func TestPinSigner_CopiesThePublicKey(t *testing.T) {
	t.Parallel()
	ec, rs, ed := signingKeys(t)
	otherEC, otherRS, _ := signingKeys(t)
	ecPub, rsPub, edPub := *ec.Public().(*ecdsa.PublicKey), *rs.Public().(*rsa.PublicKey), bytes.Clone(ed.Public().(ed25519.PublicKey))
	for name, tc := range map[string]struct {
		pub    crypto.PublicKey
		want   crypto.Signer
		change func()
	}{
		"ECDSA":   {&ecPub, ec, func() { ecPub = *otherEC.Public().(*ecdsa.PublicKey) }},
		"RSA":     {&rsPub, rs, func() { rsPub = *otherRS.Public().(*rsa.PublicKey) }},
		"Ed25519": {ed25519.PublicKey(edPub), ed, func() { edPub[0] ^= 1 }},
	} {
		pinned, err := jose.PinSigner(funcKey{pub: func() crypto.PublicKey { return tc.pub }})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		tc.change()
		if !tc.want.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(pinned.Public()) {
			t.Errorf("%s: the pinned key moved", name)
		}
	}
}

// TestProveSigner_RefusesAnUnusablePublicKey pins that no Public result
// panics.
func TestProveSigner_RefusesAnUnusablePublicKey(t *testing.T) {
	t.Parallel()
	ec, _, _ := signingKeys(t)
	for name, pub := range map[string]crypto.PublicKey{
		"nil":               nil,
		"typed nil":         (*ecdsa.PublicKey)(nil),
		"no curve":          &ecdsa.PublicKey{},
		"no coordinates":    &ecdsa.PublicKey{Curve: elliptic.P256()},
		"one coordinate":    &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1)},                    //nolint:staticcheck // an invalid key on purpose.
		"not on the curve":  &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)},  //nolint:staticcheck // an invalid key on purpose.
		"negative":          &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(-1), Y: big.NewInt(1)}, //nolint:staticcheck // an invalid key on purpose.
		"RSA, no modulus":   &rsa.PublicKey{},
		"Ed25519, one byte": ed25519.PublicKey{1},
	} {
		key := funcKey{pub: func() crypto.PublicKey { return pub }, sign: func(d []byte, o crypto.SignerOpts) ([]byte, error) { return ec.Sign(rand.Reader, d, o) }}
		if err := jose.ProveSigner(key, jose.AlgES256); !errors.Is(err, jose.ErrUnsupportedKeyShape) {
			t.Errorf("%s: err = %v, want ErrUnsupportedKeyShape", name, err)
		}
	}
}

// TestProveSigner_PS256SaltLength pins the salt to the hash size (RFC 7518
// §3.5), for a signer that ignores the options it is given.
func TestProveSigner_PS256SaltLength(t *testing.T) {
	t.Parallel()
	_, key, _ := signingKeys(t)
	rs := key.(*rsa.PrivateKey)
	for salt, ok := range map[int]bool{32: true, rsa.PSSSaltLengthAuto: false, 1: false, 31: false, 33: false} {
		err := jose.ProveSigner(funcKey{pub: rs.Public, sign: func(d []byte, _ crypto.SignerOpts) ([]byte, error) {
			return rsa.SignPSS(rand.Reader, rs, crypto.SHA256, d, &rsa.PSSOptions{SaltLength: salt})
		}}, jose.AlgPS256)
		if ok != (err == nil) || !ok && !errors.Is(err, jose.ErrSignerFailed) {
			t.Errorf("salt length %d: err = %v, want accepted = %v", salt, err, ok)
		}
	}
}
