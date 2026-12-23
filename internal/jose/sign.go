package jose

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"

	josev4 "github.com/go-jose/go-jose/v4"
)

// SignCompact signs claims as a compact JWS under alg with key, naming kid
// in the protected header. alg must be on the allow-list and match the key
// shape; a mismatch wraps [ErrUnsupportedKeyShape].
func SignCompact(key crypto.Signer, alg Algorithm, kid string, claims any) (string, error) {
	if !alg.IsAllowed() {
		return "", fmt.Errorf("jose: sign: alg %q is not allowed", alg)
	}
	if err := AssertAlgKeyShape(string(alg), key.Public()); err != nil {
		return "", err
	}
	signer, err := josev4.NewSigner(josev4.SigningKey{
		Algorithm: josev4.SignatureAlgorithm(alg),
		Key:       josev4.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(alg), Use: "sig"},
	}, nil)
	if err != nil {
		return "", fmt.Errorf("jose: sign: build signer: %w", err)
	}
	return SerializeClaims(signer, claims)
}

// SerializeClaims signs claims, which must encode as a JSON object, and
// returns the compact JWS. It is the one way a claims set reaches a signer:
// the go-jose jwt builder encodes with its own copy of encoding/json, which
// writes a [json.Number] as a string. As with [json.Marshal], "<", ">" and
// "&" leave as \u escapes, which decode to the same value.
func SerializeClaims(signer josev4.Signer, claims any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("jose: sign: marshal claims: %w", err)
	}
	if payload[0] != '{' {
		return "", errors.New("jose: sign: claims are not a JSON object")
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("jose: sign: %w", err)
	}
	return obj.CompactSerialize()
}
