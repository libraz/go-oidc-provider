// Package idtokenhint verifies that a presented id_token_hint is an ID
// Token this OP issued, and returns the claims the presenting endpoint
// needs to decide what to do with it.
//
// Two endpoints accept an id_token_hint and they read it for opposite
// purposes. At RP-Initiated Logout the hint is what names the client:
// the caller is an unauthenticated browser, so the token's audience is
// the only binding the OP has. At CIBA back-channel authentication the
// client has already authenticated on the same request, so the hint is
// checked against a client_id the OP already knows and is read for its
// sub.
//
// That difference is a policy the endpoints own — it decides which
// audience shapes are acceptable, whether a stale token may be admitted,
// and which claims are mandatory. What it does not change is the
// question underneath it: was this token minted by this OP. [Verify]
// answers exactly that and stops, so the parse, key resolution,
// signature, and issuer checks cannot drift apart between the two
// endpoints while their audience rules legitimately differ.
package idtokenhint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/internal/keys"
)

// Sentinel errors returned by [Verify]. Callers translate them into
// their own endpoint-scoped errors: both endpoints deliberately collapse
// every cause onto a single wire response so the surface is not an
// oracle for which check failed, and both keep the distinction in their
// own vocabulary so log analysis can still tell the causes apart.
var (
	// ErrUnverifiable signals that the caller passed no keyset, so the
	// OP has no way to check the presented token. It is a wiring fault
	// rather than a client error.
	ErrUnverifiable = errors.New("idtokenhint: no OP keyset to verify against")

	// ErrMalformed signals that the input is not a syntactically valid
	// compact-serialised JWS, that its alg is outside the project
	// allow-list, that its typ header names a token kind other than an
	// ID Token, or that its payload is not a JSON object.
	ErrMalformed = errors.New("idtokenhint: malformed")

	// ErrSignature signals that signature verification failed, that the
	// kid header is missing, that the kid names no live entry in the OP
	// keyset, or that the alg header is not the one that entry signs with.
	ErrSignature = errors.New("idtokenhint: signature invalid")

	// ErrIssuer signals that the payload's iss claim is missing or does
	// not equal the OP issuer. Without the check, a kid collision would
	// be enough to replay a token this OP never minted — or one it
	// minted for a different tenant.
	ErrIssuer = errors.New("idtokenhint: issuer mismatch")
)

// Claims are the verified members of an id_token_hint. Audience is left
// as raw JSON because RFC 7519 §4.1.3 permits both a bare string and an
// array of strings, and the two endpoints interrogate the value
// differently: use [Contains] or [First] rather than decoding it again.
type Claims struct {
	Issuer   string
	Subject  string
	Audience json.RawMessage
	AZP      string
	IssuedAt int64 // seconds; 0 when absent
}

// Verify parses raw, verifies its signature against set, and asserts
// that the payload's iss claim equals issuer. An empty issuer skips the
// issuer check; every other check is unconditional. A typ header other
// than the ID Token's "JWT" is refused, so another OP-signed artefact
// (a logout token, a JWT access token) cannot pass as a hint.
//
// Verify enforces nothing about the audience, the subject, or freshness.
// Those are the caller's to decide and the two endpoints decide them
// differently — see the package comment.
//
// ctx carries no I/O of its own. It travels so the keyset can name the
// request in its retired-kid audit event when a hint arrives signed by a
// key the OP has since retired.
func Verify(ctx context.Context, set *keys.Set, issuer, raw string) (Claims, error) {
	if set == nil {
		return Claims{}, ErrUnverifiable
	}
	jws, _, err := jose.ParseSigned(raw)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !idTokenType(jws.Signatures[0].Protected.ExtraHeaders["typ"]) {
		return Claims{}, fmt.Errorf("%w: typ is not an ID Token type", ErrMalformed)
	}
	kid := jws.Signatures[0].Header.KeyID
	if kid == "" {
		return Claims{}, ErrSignature
	}
	entry, ok := set.Find(ctx, kid)
	if !ok {
		return Claims{}, ErrSignature
	}
	// Each key verifies under exactly one alg (RFC 8725 §3.1).
	if !entry.AcceptsAlg(jws.Signatures[0].Header.Algorithm) {
		return Claims{}, fmt.Errorf("%w: alg is not the key's alg", ErrSignature)
	}
	payload, err := jws.Verify(entry.Signer.Public())
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	claims, err := decodeClaims(payload)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if issuer != "" && claims.Issuer != issuer {
		return Claims{}, ErrIssuer
	}
	return claims, nil
}

func decodeClaims(payload []byte) (Claims, error) {
	raw, err := jose.DecodeClaims(payload)
	if err != nil {
		return Claims{}, err
	}
	claims := Claims{Audience: raw["aud"]}
	for name, dst := range map[string]*string{"iss": &claims.Issuer, "sub": &claims.Subject, "azp": &claims.AZP} {
		if *dst, _, err = raw.String(name); err != nil {
			return Claims{}, err
		}
	}
	issuedAt, present, err := raw.Time("iat")
	if err != nil {
		return Claims{}, err
	}
	if present {
		claims.IssuedAt = issuedAt.Unix()
	}
	return claims, nil
}

// idTokenType reports whether a typ header value is one an ID Token may
// carry: absent, or "JWT" compared case-insensitively (RFC 7515 §4.1.9).
func idTokenType(typ any) bool {
	if typ == nil {
		return true
	}
	s, ok := typ.(string)
	return ok && jose.IsTypJWT(s)
}

// IssuedTo reports whether the hint was issued to clientID: aud contains it,
// and azp, when present, names it (OIDC Core 1.0 §2). A token that lists
// clientID among its audiences but was issued to another party is refused.
func (c Claims) IssuedTo(clientID string) bool {
	return Contains(c.Audience, clientID) && (c.AZP == "" || c.AZP == clientID)
}

// Contains reports whether the aud claim includes want. An empty want,
// an absent claim, or a value that decodes as neither a string nor an
// array of strings returns false, so an unparseable audience fails
// closed.
func Contains(raw json.RawMessage, want string) bool {
	if want == "" {
		return false
	}
	aud, err := jose.DecodeAudience(raw)
	return err == nil && slices.Contains(aud, want)
}

// First returns the first audience value. A missing claim, an empty
// array, or an empty first element yields [ErrMalformed]: a caller that
// reaches for First is one that identifies the requesting client from
// the audience, and an audience naming nobody cannot do that.
func First(raw json.RawMessage) (string, error) {
	aud, err := jose.DecodeAudience(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if len(aud) == 0 || aud[0] == "" {
		return "", ErrMalformed
	}
	return aud[0], nil
}
