package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jsontext"
)

// ErrNoUsableJWK reports that a JWK Set was syntactically well-formed and
// declared at least one member, but none of them could be decoded into a
// key this build understands.
var ErrNoUsableJWK = errors.New("jose: JWK set contains no usable key")

// errDegenerateJWK reports a member that decodes but holds no valid key.
var errDegenerateJWK = errors.New("jose: JWK is not a valid key")

// KeyRestrictionError reports a public key whose "use" and "key_ops" members
// leave it no purpose here, or contradict each other.
type KeyRestrictionError struct {
	// KeyID is the key's "kid", empty when it has none.
	KeyID string
}

func (e *KeyRestrictionError) Error() string {
	return "jose: the use and key_ops of JWK " + strconv.Quote(e.KeyID) + " permit no operation"
}

// JWK exposes the minimal inline-JWKS fields callers outside internal/jose
// need for key-shape validation without importing go-jose directly.
type JWK struct {
	KeyID     string
	Algorithm string
	Use       string
	Key       crypto.PublicKey
}

// DecodeJWKSet decodes a JWK Set document member by member, dropping the
// members this build cannot represent. RFC 7517 §5 directs implementations
// to ignore JWKs whose "kty" they do not understand, that are missing
// required members, or whose values fall outside the supported ranges. The
// underlying JOSE library instead fails the whole document as soon as one
// member is unsupported, which would lock a relying party out of every
// JWKS-backed path the moment it published, say, an X25519 encryption key
// alongside its ES256 signing key.
//
// A public key's "key_ops" is folded into its Use (see [declaredUse]), so a
// caller that honours Use honours both members. A key whose members leave it
// no purpose, or contradict each other, is dropped.
//
// The second return value is the number of members the document declared,
// dropped ones included, so callers can bound cardinality on the wire shape
// rather than on the survivors. It is populated even when the function
// returns [ErrNoUsableJWK], so a caller that enforces a cardinality budget
// can apply it before inspecting the error.
//
// A document that declares no members decodes to an empty set without
// error; callers that require at least one key check the length themselves.
func DecodeJWKSet(raw []byte) (*josev4.JSONWebKeySet, int, error) {
	set, declared, _, err := decodeJWKSet(raw)
	return set, declared, err
}

// decodeJWKSet is [DecodeJWKSet] that also reports the first key it dropped
// for its "use" and "key_ops", nil when there is none.
func decodeJWKSet(raw []byte) (set *josev4.JSONWebKeySet, declared int, restricted *KeyRestrictionError, err error) {
	members, err := jwkSetMembers(raw)
	if err != nil {
		return nil, 0, nil, err
	}
	set = &josev4.JSONWebKeySet{Keys: make([]josev4.JSONWebKey, 0, len(members))}
	for _, member := range members {
		key, err := decodeJWK(member)
		if err != nil {
			var restriction *KeyRestrictionError
			if restricted == nil && errors.As(err, &restriction) {
				restricted = restriction
			}
			continue
		}
		set.Keys = append(set.Keys, key)
	}
	if len(set.Keys) == 0 && len(members) > 0 {
		return nil, len(members), restricted, ErrNoUsableJWK
	}
	return set, len(members), restricted, nil
}

// jwkSetMembers returns the elements of the set's "keys" member. It reads a
// map, because encoding/json matches struct fields without regard to case
// and JWK member names are case-sensitive (RFC 7517 §4).
func jwkSetMembers(raw []byte) ([]json.RawMessage, error) {
	if !jsontext.IsUnicode(raw) {
		return nil, errors.New("jose: a string of the JWK Set is not Unicode")
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, err
	}
	keys, ok := envelope["keys"]
	if !ok {
		return nil, nil
	}
	var members []json.RawMessage
	if err := json.Unmarshal(keys, &members); err != nil {
		return nil, err
	}
	return members, nil
}

// decodeJWK decodes one member of a key set, with a public key's "key_ops"
// folded into its Use. A key those two leave without a purpose is a
// [KeyRestrictionError].
func decodeJWK(member []byte) (josev4.JSONWebKey, error) {
	var key josev4.JSONWebKey
	if err := key.UnmarshalJSON(member); err != nil {
		return josev4.JSONWebKey{}, err
	}
	// Valid rejects decodable-but-degenerate keys (an RSA exponent of 0,
	// say) that would otherwise reach Thumbprint and verification.
	if !key.Valid() {
		return josev4.JSONWebKey{}, errDegenerateJWK
	}
	if !key.IsPublic() {
		return key, nil
	}
	use, ok := declaredUse(key, member)
	if !ok {
		return josev4.JSONWebKey{}, &KeyRestrictionError{KeyID: key.KeyID}
	}
	key.Use = use
	return key, nil
}

// declaredUse returns the one "use" value that states what key's "use" and
// "key_ops" members permit; empty means either purpose. RFC 7517 §4.3
// requires the two to agree when both are present, so ok is false when they
// do not, and when key_ops names nothing a public key of this type does.
//
// A "use" other than sig and enc is returned as it is; no caller accepts it.
//
// An empty key_ops permits nothing, with one exception: an EC key with an
// empty array is an encryption key and never a signature-verification key,
// because Web Crypto exports ECDH public keys that way.
func declaredUse(key josev4.JSONWebKey, member []byte) (use string, ok bool) {
	var declared map[string]json.RawMessage // exact names, see jwkSetMembers
	if err := json.Unmarshal(member, &declared); err != nil {
		return "", false
	}
	var keyOps *[]string
	if raw, present := declared["key_ops"]; present {
		if err := json.Unmarshal(raw, &keyOps); err != nil {
			return "", false
		}
	}
	if keyOps == nil || (key.Use != "" && key.Use != "sig" && key.Use != "enc") {
		return key.Use, true
	}
	use, ok = keyOpsUse(key.Key, *keyOps)
	if !ok || (key.Use != "" && key.Use != use) {
		return "", false
	}
	return use, true
}

// keyOpsUse returns the "use" value ops amounts to for the public key pub,
// empty when ops permits both purposes, and ok false when it permits neither.
func keyOpsUse(pub crypto.PublicKey, ops []string) (use string, ok bool) {
	encrypts := false
	switch pub.(type) {
	case *rsa.PublicKey:
		encrypts = slices.Contains(ops, "encrypt") || slices.Contains(ops, "wrapKey")
	case *ecdsa.PublicKey:
		encrypts = len(ops) == 0 || slices.Contains(ops, "deriveKey") || slices.Contains(ops, "deriveBits")
	}
	switch verifies := slices.Contains(ops, "verify"); {
	case verifies && encrypts:
		return "", true
	case verifies:
		return "sig", true
	case encrypts:
		return "enc", true
	default:
		return "", false
	}
}

// ParseJWKSet parses a JWKS document and returns the valid keys it contains.
// Members the JOSE layer cannot decode are ignored (see [DecodeJWKSet]),
// except one that carries a private or symmetric key, which is
// [ErrUnsupportedKeyShape] even beside a usable key: the document is meant to
// be public, so the secret is in the wrong place. A key [DecodeJWKSet] drops
// for its "use" and "key_ops" is a [*KeyRestrictionError]: whoever hands over
// the document can still correct it, which the reader of a fetched one cannot
// ask for. That reader calls [ParseFetchedJWKSet].
//
// A member name repeated in the set or in one of its keys is
// [ErrDuplicateClaim]: readers take one of the two, and the other could hide a
// secret in the document that is kept.
func ParseJWKSet(raw []byte) ([]JWK, error) {
	if err := refuseRepeatedMember(raw); err != nil {
		return nil, err
	}
	if declaresSecretKey(raw) {
		return nil, fmt.Errorf("%w: a public key set holds a private or symmetric key", ErrUnsupportedKeyShape)
	}
	set, _, restricted, err := decodeJWKSet(raw)
	if restricted != nil {
		return nil, restricted
	}
	if err != nil {
		return nil, err
	}
	return publicJWKs(set)
}

// ParseFetchedJWKSet is [ParseJWKSet] for a document the OP fetched or stored
// earlier: a private key, and a key whose "use" and "key_ops" leave it no
// purpose, are ignored.
func ParseFetchedJWKSet(raw []byte) ([]JWK, error) {
	set, _, err := DecodeJWKSet(raw)
	if err != nil {
		return nil, err
	}
	set.Keys = slices.DeleteFunc(set.Keys, func(key josev4.JSONWebKey) bool { return !key.IsPublic() })
	if len(set.Keys) == 0 {
		return nil, ErrNoUsableJWK
	}
	return publicJWKs(set)
}

// refuseRepeatedMember returns [ErrDuplicateClaim] when the set, or one of its
// keys, names a member twice. Any other fault is left to the decoder.
func refuseRepeatedMember(raw []byte) error {
	if _, err := decodeObject(raw); errors.Is(err, ErrDuplicateClaim) {
		return err
	}
	members, err := jwkSetMembers(raw)
	if err != nil {
		return nil //nolint:nilerr // The decoder reports a malformed document.
	}
	for _, member := range members {
		if _, err := decodeObject(member); errors.Is(err, ErrDuplicateClaim) {
			return err
		}
	}
	return nil
}

// declaresSecretKey reports whether a member of the set carries secret key
// material (RFC 7518 §6). It reads the members themselves, because the JOSE
// layer drops a symmetric or malformed private key like an unknown one, and
// reads an RSA key with primes but no "d" as a public key.
func declaresSecretKey(raw []byte) bool {
	members, err := jwkSetMembers(raw)
	if err != nil {
		return false // The decoder reports a malformed document.
	}
	secret := map[string][]string{
		"EC":  {"d"},
		"RSA": {"d", "p", "q", "dp", "dq", "qi", "oth"},
		"OKP": {"d"},
		"AKP": {"priv"},
	}
	return slices.ContainsFunc(members, func(raw json.RawMessage) bool {
		var member map[string]any
		if err := json.Unmarshal(raw, &member); err != nil {
			return false // Not an object, so not a key.
		}
		kty, _ := member["kty"].(string)
		return kty == "oct" || slices.ContainsFunc(secret[kty], func(name string) bool {
			return member[name] != nil
		})
	})
}

func publicJWKs(set *josev4.JSONWebKeySet) ([]JWK, error) {
	out := make([]JWK, 0, len(set.Keys))
	for _, key := range set.Keys {
		// crypto.PublicKey is an alias for `any`, so the previous
		// `key.Key.(crypto.PublicKey)` assertion never failed and admitted
		// private (and symmetric) keys as if they were verification keys.
		// A JWKS advertised for signature verification MUST carry only
		// public asymmetric keys; reject anything else. IsPublic reports
		// false for private and symmetric (oct) keys.
		if !key.IsPublic() {
			return nil, ErrUnsupportedKeyShape
		}
		out = append(out, JWK{KeyID: key.KeyID, Algorithm: key.Algorithm, Use: key.Use, Key: key.Key})
	}
	return out, nil
}
