package jose

import (
	"errors"
	"strconv"
)

// JWKVerdict is what [ClassifyJWK] makes of a key another party supplies.
type JWKVerdict int

const (
	// JWKUsable verifies signatures or receives encrypted responses here.
	JWKUsable JWKVerdict = iota
	// JWKForeign is well formed but only of use to another server.
	JWKForeign
	// JWKUnusable is a kind of key the OP uses, declared or sized so that it
	// cannot.
	JWKUnusable
)

var (
	// ErrUnsupportedKeyUse reports a JWK "use" other than "sig" and "enc".
	ErrUnsupportedKeyUse = errors.New("jose: unsupported key use")
	// ErrKeyUseConflictsWithAlg reports a JWK whose "use" rules out its "alg".
	ErrKeyUseConflictsWithAlg = errors.New("jose: key use conflicts with its alg")
)

// UnusableKeyError names a [JWKUnusable] key. It wraps [ErrUnsupportedKeyUse],
// [ErrKeyUseConflictsWithAlg] or [ErrUnsupportedKeyShape].
type UnusableKeyError struct {
	// KeyID is the key's "kid", empty when it has none.
	KeyID  string
	Reason error
}

func (e *UnusableKeyError) Error() string {
	return e.Reason.Error() + " (JWK " + strconv.Quote(e.KeyID) + ")"
}

func (e *UnusableKeyError) Unwrap() error { return e.Reason }

// jwkPurpose is what a registered algorithm name says about a key: its "use",
// and the key types and, for ECDSA, the curve it takes.
type jwkPurpose struct{ use, kty, crv string }

// registeredJWKAlgs lists the algorithm names of the IANA JOSE registry that
// take a public key of a type the decoder knows. It alone decides whether an
// "alg" is a name another server may offer or no algorithm at all.
//
//nolint:gochecknoglobals // closed list, intentional package state.
var registeredJWKAlgs = map[string]jwkPurpose{
	"RS256": {"sig", jwkKtyRSA, ""}, "RS384": {"sig", jwkKtyRSA, ""}, "RS512": {"sig", jwkKtyRSA, ""},
	"PS256": {"sig", jwkKtyRSA, ""}, "PS384": {"sig", jwkKtyRSA, ""}, "PS512": {"sig", jwkKtyRSA, ""},
	"ES256": {"sig", jwkKtyEC, jwkCrvP256}, "ES384": {"sig", jwkKtyEC, jwkCrvP384}, "ES512": {"sig", jwkKtyEC, jwkCrvP521},
	"EdDSA": {"sig", jwkKtyOKP, jwkCrvEd25519}, "Ed25519": {"sig", jwkKtyOKP, jwkCrvEd25519},
	"RSA1_5": {"enc", jwkKtyRSA, ""}, "RSA-OAEP": {"enc", jwkKtyRSA, ""}, "RSA-OAEP-256": {"enc", jwkKtyRSA, ""},
	"RSA-OAEP-384": {"enc", jwkKtyRSA, ""}, "RSA-OAEP-512": {"enc", jwkKtyRSA, ""},
	"ECDH-ES": {"enc", jwkKtyEC, ""}, "ECDH-ES+A128KW": {"enc", jwkKtyEC, ""},
	"ECDH-ES+A192KW": {"enc", jwkKtyEC, ""}, "ECDH-ES+A256KW": {"enc", jwkKtyEC, ""},
}

// ClassifyJWK judges a decoded public key by its use, alg, type and size: the
// first rule that applies decides, and a key none applies to is usable. A
// [JWKUnusable] key comes with an [UnusableKeyError]; a set handed over is refused for
// such a key, and in a fetched set it is skipped. A [JWKForeign] key is
// skipped in both, like a member the decoder drops (RFC 7517 §5).
func ClassifyJWK(key JWK) (JWKVerdict, error) {
	shapeAlg, kty, crv, supported := KeyShape(key.Key)
	purpose, registered := registeredJWKAlgs[key.Algorithm]
	declared := key.Algorithm != ""
	for _, rule := range []struct {
		applies bool
		verdict JWKVerdict
		reason  error
	}{
		{key.Use != "" && key.Use != "sig" && key.Use != "enc", JWKUnusable, ErrUnsupportedKeyUse},
		{!supported, JWKUnusable, ErrUnsupportedKeyShape},
		{declared && !registered, JWKUnusable, ErrUnsupportedKeyShape},
		{declared && key.Use != "" && key.Use != purpose.use, JWKUnusable, ErrKeyUseConflictsWithAlg},
		{declared && (kty != purpose.kty || purpose.crv != "" && crv != purpose.crv), JWKUnusable, ErrUnsupportedKeyShape},
		{declared && !offered(key.Algorithm), JWKForeign, nil},
		// P-384 and P-521 sign with an algorithm the OP does not accept. With
		// no purpose declared they still take encrypted responses.
		{key.Use == "sig" && !Algorithm(shapeAlg).IsAllowed(), JWKForeign, nil},
	} {
		if !rule.applies {
			continue
		}
		if rule.reason != nil {
			return rule.verdict, &UnusableKeyError{KeyID: key.KeyID, Reason: rule.reason}
		}
		return rule.verdict, nil
	}
	return JWKUsable, nil
}

// offered reports whether the OP verifies or encrypts with alg.
func offered(alg string) bool {
	return Algorithm(alg).IsAllowed() || JWEAlg(alg).IsAllowed()
}
