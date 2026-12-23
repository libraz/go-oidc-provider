package jar

import (
	"bytes"
	"encoding/json"
	"fmt"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// Object is the parsed view of a JAR request object. The struct holds
// the original compact JWS so the caller can hand it to a verifier, the
// parsed header values that drove the keyset lookup, and the decoded
// claim bag (kept untyped because RFC 9101 admits any of the OAuth /
// OIDC authorization parameters as a claim).
//
// Object fields are read-only; callers MUST NOT mutate the JWS or the
// claim map after construction.
type Object struct {
	// Raw is the compact-serialised JWS the client presented. It is
	// preserved so audit logs can reproduce the input; the verifier
	// re-parses Raw rather than trusting the parsed projection.
	Raw string

	// Algorithm is the [jose.Algorithm] taken from the JWS protected
	// header. The value is already inside the project allow-list when
	// Object reaches the caller, so the per-client pin is the only
	// remaining check.
	Algorithm jose.Algorithm

	// KeyID is the "kid" header carried by the JWS, or "" when the
	// header is absent. The verifier uses it to pick a key from the
	// resolved client keyset.
	KeyID string

	// Type is the "typ" protected header. RFC 9101 §10.8 uses
	// "oauth-authz-req+jwt" to separate request objects from other
	// client-signed JWTs that may share key material.
	Type string

	// Claims is the decoded payload as a generic map. JSON numbers are
	// decoded into json.Number values so the claim consumer can pick
	// the integer / float interpretation explicitly, and the parameters
	// that are JSON documents stay a json.RawMessage. RFC 9101 §6.1
	// forbids nested "request" / "request_uri" inside the payload;
	// [Verify] enforces that rule.
	Claims map[string]any

	// jws is the underlying go-jose object retained for signature
	// verification. It is not exported because callers should go
	// through [Verifier.Verify] rather than reaching into go-jose
	// internals directly.
	jws *josev4.JSONWebSignature
}

// Parse splits raw into header + payload without verifying the signature.
// The return value is suitable for inspecting "kid" / "alg" before the
// caller looks up the matching keyset.
//
// Parse rejects "alg=none", the HMAC family, and any value outside the
// project allow-list (see [jose.Algorithm]). The check happens
// before any signature work so a downgrade attack cannot trick a later
// verifier into accepting a weaker primitive.
func Parse(raw string) (*Object, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: empty request object", ErrParse)
	}
	jws, alg, err := jose.ParseSigned(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrParse, err)
	}
	if len(jws.Signatures) != 1 {
		return nil, fmt.Errorf("%w: request object must carry exactly one signature", ErrParse)
	}
	hdr := jws.Signatures[0].Header
	// A typ that is not a string must not read as the absent one, which is
	// accepted.
	typValue, hasTyp := hdr.ExtraHeaders[josev4.HeaderType]
	typ, isString := typValue.(string)
	if hasTyp && !isString {
		return nil, fmt.Errorf("%w: typ is not a string", ErrTypeInvalid)
	}
	claims, err := decodeClaims(jws.UnsafePayloadWithoutVerification())
	if err != nil {
		return nil, err
	}
	return &Object{
		Raw:       raw,
		Algorithm: alg,
		KeyID:     hdr.KeyID,
		Type:      typ,
		Claims:    claims,
		jws:       jws,
	}, nil
}

// decodeClaims decodes payload, the JSON object body of a JWS, into a
// claim map under the rules of [jose.DecodeClaims]. [Parse] calls it on the
// unverified payload so [Object.Claims] is populated before signature
// verification (the keyset lookup needs the header, not the claims); the
// caller MUST NOT trust the values until [Verifier.Verify] confirms the
// signature.
func decodeClaims(payload []byte) (map[string]any, error) {
	raw, err := jose.DecodeClaims(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: decode payload: %w", ErrParse, err)
	}
	out := make(map[string]any, len(raw))
	for name, value := range raw {
		// Left undecoded: a decode here would settle a repeated nested
		// member before the parameter's own parser sees it.
		if _, isJSON := mergeJSONClaims[name]; isJSON {
			out[name] = value
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(value))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("%w: decode claim %q: %w", ErrParse, name, err)
		}
		out[name] = v
	}
	return out, nil
}
