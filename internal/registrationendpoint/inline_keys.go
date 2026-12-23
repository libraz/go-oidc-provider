package registrationendpoint

import (
	"encoding/json"
	"errors"

	"github.com/libraz/go-oidc-provider/internal/httpx"
	internaljose "github.com/libraz/go-oidc-provider/internal/jose"
)

// usableInlineKeys returns the keys of an inline jwks the OP can use, and
// fails when there is none. handed marks a set a client or the operator hands
// over: whoever sent an unusable key is there to correct it, so the set is
// refused. In a set the OP fetched the key is skipped. A foreign key, like a
// member the JOSE layer cannot decode, is skipped in both (RFC 7517 §5).
//
// namesCertificate marks the set of a self_signed_tls_client_auth client. Its
// keys are compared with the certificate's and never used, so a foreign key
// serves and the result may be empty.
func usableInlineKeys(raw json.RawMessage, handed, namesCertificate bool) ([]internaljose.JWK, error) {
	parse := internaljose.ParseFetchedJWKSet
	if handed {
		parse = internaljose.ParseJWKSet
	}
	keys, err := parse(raw)
	if err != nil {
		return nil, inlineKeySetError(err)
	}
	if len(keys) == 0 {
		return nil, errInvalidClientMetadata("jwks must contain at least one key")
	}
	var usable []internaljose.JWK
	served := false
	for _, key := range keys {
		switch verdict, err := internaljose.ClassifyJWK(key); {
		case verdict == internaljose.JWKUsable:
			usable = append(usable, key)
			served = true
		case verdict == internaljose.JWKForeign && namesCertificate:
			served = true
		case verdict == internaljose.JWKUnusable && handed:
			return nil, inlineKeyError(err)
		}
	}
	if !served {
		return nil, errInvalidClientMetadata("jwks must contain at least one supported key")
	}
	return usable, nil
}

func inlineKeySetError(err error) error {
	var restricted *internaljose.KeyRestrictionError
	switch {
	case errors.As(err, &restricted):
		return errInvalidClientMetadata("jwks key use and key_ops permit no operation the OP performs with a public key; kid " + httpx.EchoValue(restricted.KeyID))
	case errors.Is(err, internaljose.ErrUnsupportedKeyShape):
		return errInvalidClientMetadata("jwks must contain public asymmetric keys only")
	case errors.Is(err, internaljose.ErrDuplicateClaim):
		return errInvalidClientMetadata("jwks names a member twice")
	case errors.Is(err, internaljose.ErrNoUsableJWK):
		return errInvalidClientMetadata("jwks must contain at least one supported key")
	default:
		return errInvalidClientMetadata("jwks is malformed")
	}
}

func inlineKeyError(err error) error {
	var kid string
	var unusable *internaljose.UnusableKeyError
	if errors.As(err, &unusable) {
		kid = unusable.KeyID
	}
	switch {
	case errors.Is(err, internaljose.ErrUnsupportedKeyUse):
		return errInvalidClientMetadata("jwks contains an unsupported key use; kid " + httpx.EchoValue(kid))
	case errors.Is(err, internaljose.ErrKeyUseConflictsWithAlg):
		return errInvalidClientMetadata("jwks contains a key whose use conflicts with its alg; kid " + httpx.EchoValue(kid))
	default:
		return errInvalidClientMetadata("jwks contains an unsupported key; kid " + httpx.EchoValue(kid))
	}
}
