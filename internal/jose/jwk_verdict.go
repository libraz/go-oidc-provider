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

// ClassifyJWK judges a decoded public key by its use, alg, type and size: the
// first rule that applies decides, and a key none applies to is usable. A
// [JWKUnusable] key comes with an [UnusableKeyError]; a set handed over is refused for
// such a key, and in a fetched set it is skipped. A [JWKForeign] key is
// skipped in both, like a member the decoder drops (RFC 7517 §5).
func ClassifyJWK(key JWK) (JWKVerdict, error) {
	jweAlg, encrypts := ParseJWEAlg(key.Algorithm)
	signs := key.Algorithm != "" && !encrypts
	signingAlg, _, _, supported := KeyShape(key.Key)
	for _, rule := range []struct {
		applies bool
		verdict JWKVerdict
		reason  error
	}{
		{key.Use != "" && key.Use != "sig" && key.Use != "enc", JWKUnusable, ErrUnsupportedKeyUse},
		{!supported, JWKUnusable, ErrUnsupportedKeyShape},
		{encrypts && key.Use == "sig", JWKUnusable, ErrKeyUseConflictsWithAlg},
		{encrypts && AssertJWEAlgKeyShape(jweAlg, key.Key) != nil, JWKUnusable, ErrUnsupportedKeyShape},
		{signs && key.Use == "enc", JWKUnusable, ErrKeyUseConflictsWithAlg},
		{signs && AssertAlgKeyShape(key.Algorithm, key.Key) != nil, JWKUnusable, ErrUnsupportedKeyShape},
		// P-384 and P-521 sign with an algorithm the OP does not accept. With
		// no purpose declared they still take encrypted responses.
		{(signs || key.Use == "sig") && !Algorithm(signingAlg).IsAllowed(), JWKForeign, nil},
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
