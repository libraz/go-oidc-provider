package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	josev4 "github.com/go-jose/go-jose/v4"
)

// ErrSignerFailed reports a [crypto.Signer] that returned an error, or output
// that is not a signature of the expected form.
var ErrSignerFailed = errors.New("jose: the signing key did not produce a signature")

// NewSigner returns the JOSE signer for key under alg, with kid and, when it
// is not empty, typ in the protected header. alg must be on the allow-list and
// match the public key; a mismatch wraps [ErrUnsupportedKeyShape].
//
// The key is only ever reached through [crypto.Signer], so one held in a KMS
// or HSM signs the same way as one in memory.
func NewSigner(key crypto.Signer, alg Algorithm, kid, typ string) (josev4.Signer, error) {
	if !alg.IsAllowed() {
		return nil, fmt.Errorf("jose: sign: alg %q is not allowed", alg)
	}
	if err := AssertAlgKeyShape(string(alg), key.Public()); err != nil {
		return nil, err
	}
	var opts *josev4.SignerOptions
	if typ != "" {
		opts = (&josev4.SignerOptions{}).WithType(josev4.ContentType(typ))
	}
	signer, err := josev4.NewSigner(josev4.SigningKey{
		Algorithm: josev4.SignatureAlgorithm(alg),
		Key:       josev4.JSONWebKey{Key: opaqueKey{key: key, alg: alg}, KeyID: kid, Algorithm: string(alg), Use: "sig"},
	}, opts)
	if err != nil {
		return nil, fmt.Errorf("jose: sign: build signer: %w", err)
	}
	return signer, nil
}

// ProveSigner signs once with key under alg and verifies the result against
// key's own public half.
func ProveSigner(key crypto.Signer, alg Algorithm) error {
	compact, err := SignCompact(key, alg, "", struct{}{})
	if err != nil {
		return err
	}
	signed, err := josev4.ParseSignedCompact(compact, []josev4.SignatureAlgorithm{josev4.SignatureAlgorithm(alg)})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSignerFailed, err)
	}
	if _, err := signed.Verify(key.Public()); err != nil {
		return fmt.Errorf("%w: the signature does not verify with the signer's own public key", ErrSignerFailed)
	}
	return nil
}

// opaqueKey presents a [crypto.Signer] to the JOSE library, which otherwise
// accepts the concrete key types of the standard library only.
type opaqueKey struct {
	key crypto.Signer
	alg Algorithm
}

func (k opaqueKey) Public() *josev4.JSONWebKey { return &josev4.JSONWebKey{Key: k.key.Public()} }

func (k opaqueKey) Algs() []josev4.SignatureAlgorithm {
	return []josev4.SignatureAlgorithm{josev4.SignatureAlgorithm(k.alg)}
}

func (k opaqueKey) SignPayload(payload []byte, _ josev4.SignatureAlgorithm) ([]byte, error) {
	digest := sha256.Sum256(payload)
	message, opts := digest[:], crypto.SignerOpts(crypto.SHA256)
	if k.alg == AlgPS256 {
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	}
	if k.alg == AlgEdDSA {
		// Ed25519 signs the message itself.
		message, opts = payload, crypto.Hash(0)
	}
	sig, err := k.key.Sign(rand.Reader, message, opts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignerFailed, err)
	}
	want := ed25519.SignatureSize
	switch pub := k.key.Public().(type) {
	case *ecdsa.PublicKey:
		return fixedWidthSignature(sig)
	case *rsa.PublicKey:
		want = pub.Size()
	}
	if len(sig) != want {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrSignerFailed, len(sig), want)
	}
	return sig, nil
}

// p256ScalarBytes is the width of R and of S in an ES256 signature (RFC 7518
// §3.4).
const p256ScalarBytes = 32

// fixedWidthSignature converts the ASN.1 signature a [crypto.Signer] returns
// for an ECDSA key into R || S.
func fixedWidthSignature(der []byte) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil {
		return nil, fmt.Errorf("%w: not an ASN.1 ECDSA signature: %w", ErrSignerFailed, err)
	}
	out := make([]byte, 2*p256ScalarBytes)
	for i, n := range []*big.Int{sig.R, sig.S} {
		if n.Sign() <= 0 || n.BitLen() > 8*p256ScalarBytes || len(rest) > 0 {
			return nil, fmt.Errorf("%w: the ECDSA signature is out of range", ErrSignerFailed)
		}
		n.FillBytes(out[i*p256ScalarBytes : (i+1)*p256ScalarBytes])
	}
	return out, nil
}
