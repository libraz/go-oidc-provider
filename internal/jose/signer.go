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
	"slices"

	josev4 "github.com/go-jose/go-jose/v4"
)

// ErrSignerFailed reports a [crypto.Signer] that returned an error, or output
// that is not a signature by the key it presents as its public half.
var ErrSignerFailed = errors.New("jose: the signing key did not produce a signature")

// pinnedKey is a [crypto.Signer] whose public half was read once.
type pinnedKey struct {
	crypto.Signer
	pub crypto.PublicKey
}

func (k pinnedKey) Public() crypto.PublicKey { return k.pub }

// PinSigner returns key with its public half read now and copied, so that
// every signature is held to that key even when the one behind a KMS or HSM is
// replaced, and Public costs no remote call. A public half that is not a valid
// key of the allow-list wraps [ErrUnsupportedKeyShape].
func PinSigner(key crypto.Signer) (crypto.Signer, error) {
	if pinned, ok := key.(pinnedKey); ok {
		return pinned, nil
	}
	pub, err := copyPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	return pinnedKey{Signer: key, pub: pub}, nil
}

func copyPublicKey(pub crypto.PublicKey) (crypto.PublicKey, error) {
	if _, _, _, ok := KeyShape(pub); !ok {
		return nil, fmt.Errorf("%w: key type %T is not in the OP allow-list", ErrUnsupportedKeyShape, pub)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		point, err := k.Bytes()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnsupportedKeyShape, err)
		}
		return ecdsa.ParseUncompressedPublicKey(k.Curve, point)
	case *rsa.PublicKey:
		return &rsa.PublicKey{N: new(big.Int).Set(k.N), E: k.E}, nil
	case ed25519.PublicKey:
		return slices.Clone(k), nil
	default:
		return pub, nil
	}
}

// NewSigner returns the JOSE signer for key under alg, with kid and, when it
// is not empty, typ in the protected header. alg must be on the allow-list and
// match the public key; a mismatch wraps [ErrUnsupportedKeyShape].
//
// The key is only ever reached through [crypto.Signer], so one held in a KMS
// or HSM signs the same way as one in memory. Each signature is verified
// before it is returned, against the public half [PinSigner] read.
func NewSigner(key crypto.Signer, alg Algorithm, kid, typ string) (josev4.Signer, error) {
	if !alg.IsAllowed() {
		return nil, fmt.Errorf("jose: sign: alg %q is not allowed", alg)
	}
	key, err := PinSigner(key)
	if err != nil {
		return nil, err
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

// ProveSigner signs once with key under alg, which verifies the result against
// key's public half.
func ProveSigner(key crypto.Signer, alg Algorithm) error {
	_, err := SignCompact(key, alg, "", struct{}{})
	return err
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
	if !verifiesUnder(k.key.Public(), message, sig, opts) {
		return nil, fmt.Errorf("%w: its answer of %d bytes does not verify as %s under its public key", ErrSignerFailed, len(sig), k.alg)
	}
	if k.alg == AlgES256 {
		return fixedWidthSignature(sig)
	}
	return sig, nil
}

// verifiesUnder reports whether sig is what a [crypto.Signer] for pub must
// return for message under opts. PSS takes the salt length of opts exactly.
func verifiesUnder(pub crypto.PublicKey, message, sig []byte, opts crypto.SignerOpts) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, message, sig)
	case ed25519.PublicKey:
		return ed25519.Verify(k, message, sig)
	case *rsa.PublicKey:
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			return rsa.VerifyPSS(k, pss.Hash, message, sig, pss) == nil
		}
		return rsa.VerifyPKCS1v15(k, opts.HashFunc(), message, sig) == nil
	default:
		return false
	}
}

// p256ScalarBytes is the width of R and of S in an ES256 signature (RFC 7518
// §3.4).
const p256ScalarBytes = 32

// fixedWidthSignature converts a verified ASN.1 ECDSA signature into R || S.
func fixedWidthSignature(der []byte) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignerFailed, err)
	}
	out := make([]byte, 2*p256ScalarBytes)
	sig.R.FillBytes(out[:p256ScalarBytes])
	sig.S.FillBytes(out[p256ScalarBytes:])
	return out, nil
}
