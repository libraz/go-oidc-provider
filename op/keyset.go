package op

import (
	"crypto"
	"time"
)

// SigningKey is one entry in a [Keyset]. It bundles a [crypto.Signer]
// (an ECDSA P-256 or RSA private key) with the key identifier the OP
// publishes alongside it in JWKS.
//
// SigningKey carries the private signer; callers MUST treat instances as
// secret and never log them.
type SigningKey struct {
	// KeyID is the "kid" header value advertised in JWKS and stamped on
	// every JWS the OP signs with this key. It MUST be unique within
	// the Keyset and stable across the key's lifetime so RP caches stay
	// warm during rotations.
	KeyID string

	// Signer is the private key implementing [crypto.Signer]. The OP
	// issues with the one algorithm [WithSigningAlgorithm] selects, so
	// the active entry MUST be ECDSA on curve P-256 for ES256 (the
	// default) or RSA of 2048 bits or more for RS256. A retiring entry
	// may be of the other type, kept only to verify what it signed, and
	// must then set NotAfter. Any other shape causes [op.New] to fail at
	// construction time. One issuing algorithm per OP removes algorithm
	// negotiation and the downgrade guard negotiation would require. The
	// verification side is wider: RS256, PS256, ES256 and EdDSA are all
	// accepted on client assertions and request objects, and that is
	// the set the discovery document advertises for them.
	//
	// The OP reaches the key through this interface alone, so a signer
	// backed by a KMS or HSM works like a key in memory. It must be safe
	// for concurrent use and return what [crypto.Signer] specifies for the
	// key type, which for ECDSA is an ASN.1 signature. [op.New] reads
	// Public once and signs once with the active entry; a retiring entry
	// is never asked to sign. Every signature is verified under the key
	// read then before it leaves the OP, so replacing the key behind a
	// signer takes a new [Keyset] entry, not a change in the backend.
	//
	// The interface has no context, so a signer that calls a remote
	// service must bound each call itself: the OP waits for it. A refresh
	// signs inside its store transaction, because the transaction stores what
	// was signed: a remote signer holds one connection of the database pool
	// for the length of its call. An error,
	// or a signature that does not verify, becomes a server_error
	// response. At the token endpoint it costs the user the authorization
	// code, which is consumed first; a refresh token can be sent again. The
	// audit event endpoint.server_error names the endpoint and the step;
	// the error itself goes to [WithLogger].
	//
	// Sign must not panic. In [New] a panic reaches the caller of New.
	// While a request is served the OP does not recover it, and the HTTP
	// server ends the request. Back-channel logout and the shared signals
	// push sign outside a request: there the OP recovers the panic, logs it
	// through [WithLogger], and that delivery fails as it does when Sign
	// returns an error.
	Signer crypto.Signer

	// NotAfter is the optional retirement deadline for the entry.
	// The zero value (the default) means "never retires"; the entry
	// continues to verify presented JWS / JWE values until the
	// embedder rebuilds the [Keyset] without it.
	//
	// A non-zero value pins the rotation window: once the OP's clock
	// advances on or past NotAfter, verification paths reject any
	// presented kid that names this entry even though the public key
	// is still advertised in JWKS for cache warmth. The asymmetry is
	// deliberate (RFC 7517 §4.5): retiring RPs see the key for as
	// long as the cache holds it, but the OP itself stops trusting
	// the kid at the deadline so a forged token that reuses the old
	// kid after a leak cannot ride past the rotation.
	//
	// The retirement gate runs only on verification ([keys.Set.Find]).
	// The active signer is selected by position in the slice and never
	// consulted against NotAfter at signing time, because the embedder
	// is expected to swap the active entry by rebuilding the [Keyset]
	// rather than letting the runtime mutate selection mid-flight. The
	// one time the deadline is read on the issuing side is at
	// construction: [op.New] fails when the first entry's deadline has
	// already been reached, because such a Provider would sign tokens
	// its own verification paths reject on sight. Deadlines on the
	// retiring entries behind it are not constrained.
	//
	// Set the deadline only after the JWKS cache overlap and the
	// longest lifetime of anything this key signed have both elapsed.
	// A key demoted from the active slot has signed tokens that
	// outlive the rotation, and the OP verifies its own JWT access
	// tokens on the way into /userinfo and /introspect: a deadline
	// stamped at the rotation instant makes every token issued just
	// before it fail there for the rest of its lifetime, while JWKS
	// still advertises the key it was signed with. The bound to clear
	// is the largest of [WithAccessTokenTTL], the ID token lifetime,
	// and any longer-lived JWS the deployment issues.
	//
	// Stable since v1.0.
	NotAfter time.Time
}

// Keyset is the ordered list of [SigningKey] values the OP advertises and
// signs with. The first entry is the active signer; subsequent entries are
// retiring keys kept in JWKS so RPs can still verify recent tokens.
//
// Keyset is a value type; callers MAY share it across Providers as long as
// every contained Signer is itself safe for concurrent use. Rotation is
// performed by constructing a new Keyset and calling [op.New] again from
// supervisor code; the library does not mutate the slice in place.
type Keyset []SigningKey
