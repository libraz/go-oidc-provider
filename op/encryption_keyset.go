package op

import (
	"crypto"
	"time"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// EncryptionKey is one entry in an [EncryptionKeyset]. It bundles a
// private key (used to decrypt inbound JWE — typically request_object
// payloads on /authorize and /par) with the kid the OP publishes
// alongside the public half on the JWKs endpoint.
//
// EncryptionKey carries a private key; callers MUST treat instances
// as secret and never log them.
//
// Stable since v1.0.
type EncryptionKey struct {
	// KeyID is the "kid" header advertised in JWKS and inspected on
	// inbound JWE protected headers to route to the right private
	// key. It MUST be unique within the [EncryptionKeyset] and stable
	// across the key's lifetime so RP caches stay warm during
	// rotations.
	KeyID string

	// PrivateKey is the asymmetric private key used to decrypt
	// inbound JWE addressed to this kid. The library accepts:
	//
	//   - *rsa.PrivateKey with N.BitLen >= 2048 (used for the
	//     RSA-OAEP-* family)
	//   - *ecdsa.PrivateKey on P-256 / P-384 / P-521 (used for the
	//     ECDH-ES family)
	//
	// Other key shapes are rejected at [op.New] construction time.
	// RFC 7517 §4.2 forbids reusing a signing key (use=sig) as an
	// encryption key (use=enc), so the [Keyset] supplied via
	// [WithKeyset] and the [EncryptionKeyset] supplied here MUST be
	// disjoint sets of key material.
	PrivateKey crypto.PrivateKey

	// Algorithm declares the one JWE alg this key serves
	// ("RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW").
	// The declaration binds decryption, not only the published JWK: a
	// ciphertext addressed to this key under any other alg is refused,
	// and discovery and client registration offer the other algs only
	// when another entry serves them.
	//
	// Empty (the default) leaves the key open to every alg that fits its
	// type and that [WithSupportedEncryptionAlgs] permits. The published
	// JWK then carries "alg" only when that is a single alg: always
	// "RSA-OAEP-256" for RSA, and none for ECDSA unless the narrowing
	// leaves one ECDH-ES variant. The member is optional (RFC 7517 §4.4);
	// relying parties read the choices from discovery's
	// request_object_encryption_alg_values_supported.
	//
	// Algorithms outside the closed allow-list
	// ([op.SupportedEncryptionAlgs]) are rejected at construction time.
	Algorithm string

	// NotAfter is the optional retirement deadline for the entry.
	// Zero (the default) means "never retires"; a non-zero value
	// is the hard retirement deadline: on or after it the OP refuses
	// to decrypt JWE addressed to this kid and stops advertising the
	// public half in JWKS. Set the deadline only after the JWKS cache
	// overlap and the longest accepted request lifetime have elapsed;
	// publishing a key after it can no longer decrypt requests would
	// cause RPs to select an unusable recipient.
	NotAfter time.Time
}

// decryptsAlg reports whether the key decrypts a JWE whose protected header
// names alg: the key type fits and [EncryptionKey.Algorithm] does not declare
// another alg.
func (k EncryptionKey) decryptsAlg(alg jose.JWEAlg) bool {
	return (k.Algorithm == "" || k.Algorithm == alg.String()) && jose.KeyMatchesJWEAlg(k.PrivateKey, alg)
}

// EncryptionKeyset is the ordered list of [EncryptionKey] values the
// OP uses to decrypt inbound JWE and publishes on the JWKs endpoint
// with use=enc. The keyset is inbound-only: an outbound JWE (id_token /
// userinfo / JARM / introspection) is encrypted to a key selected from
// the recipient client's JWKS, never from this list, so no entry here
// is ever an "active outbound key".
//
// Slice order is the trial-decryption order for a ciphertext whose
// protected header omits `kid` (RFC 7516 §4.1.6); a ciphertext that
// names a kid routes to that entry directly. The kid-less trial set is
// not the whole slice: retired entries are skipped, entries that do
// not serve the protected-header `alg` are skipped, and a
// surviving set larger than [MaxKidlessEncryptionTrialKeys] causes the
// ciphertext to be refused rather than trialled against a prefix. See
// [WithEncryptionKeyset] for what that means for a deployment holding
// many keys for one alg.
//
// Entries are published until their respective NotAfter deadline.
// During a rotation overlap,
// retain the retiring entry and use [WithJWKSRotationActive] to shorten
// JWKS caching; remove it only after that overlap and the longest
// accepted request lifetime have elapsed.
//
// EncryptionKeyset is a value type; callers MAY share it across
// Providers as long as every contained key is itself safe for
// concurrent use. Rotation is performed by constructing a new
// keyset and calling [op.New] again from supervisor code; the
// library does not mutate the slice in place.
//
// Stable since v1.0.
type EncryptionKeyset []EncryptionKey
