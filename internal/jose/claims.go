package jose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/libraz/go-oidc-provider/internal/jsontext"
)

// Bounds on a payload [DecodeClaims] accepts.
const (
	MaxClaimsSize  = MaxJWEPlaintextSize
	MaxClaimsDepth = 32
)

var (
	// ErrClaimsMalformed is returned for a payload that is not exactly one
	// JSON object in valid UTF-8 within [MaxClaimsSize] and [MaxClaimsDepth].
	ErrClaimsMalformed = errors.New("jose: malformed claims")

	// ErrDuplicateClaim is the [ErrClaimsMalformed] refinement for an object
	// naming one member twice, which two parsers may read differently.
	ErrDuplicateClaim = fmt.Errorf("%w: duplicate member name", ErrClaimsMalformed)

	// ErrClaimType is returned by an accessor for a claim of the wrong JSON
	// type, or a NumericDate out of range.
	ErrClaimType = errors.New("jose: claim has the wrong type")
)

// Claims is a decoded JSON object: each member's raw value by its exact
// name. Numbers keep the digits they were sent with.
type Claims map[string]json.RawMessage

// DecodeClaims is the one reading of a JWT claims set, verified or not. A
// struct decode folds the case of member names and keeps the last of two
// equal ones, so two readings of one payload could disagree. Names are
// case-sensitive here (RFC 7519 §4) and a repeated one is refused, at the
// top level only; decode a nested object with a second call.
func DecodeClaims(payload []byte) (Claims, error) {
	if len(payload) > MaxClaimsSize {
		return nil, fmt.Errorf("%w: %d bytes exceed the %d allowed", ErrClaimsMalformed, len(payload), MaxClaimsSize)
	}
	if !jsontext.IsUnicode(payload) {
		return nil, fmt.Errorf("%w: a string is not Unicode", ErrClaimsMalformed)
	}
	if deeperThan(payload, MaxClaimsDepth) {
		return nil, fmt.Errorf("%w: nested deeper than %d", ErrClaimsMalformed, MaxClaimsDepth)
	}
	return decodeObject(payload)
}

// decodeObject decodes the top level of one JSON object by exact member
// name and refuses a repeated name with [ErrDuplicateClaim].
func decodeObject(payload []byte) (Claims, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("%w: not a JSON object", ErrClaimsMalformed)
	}
	claims := Claims{}
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return nil, fmt.Errorf("%w: invalid member name", ErrClaimsMalformed)
		}
		if _, dup := claims[name]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateClaim, name)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("%w: member %q: %w", ErrClaimsMalformed, name, err)
		}
		claims[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrClaimsMalformed, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the object", ErrClaimsMalformed)
	}
	return claims, nil
}

// deeperThan reports whether b opens more than limit objects and arrays
// inside one another, skipping string contents.
func deeperThan(b []byte, limit int) bool {
	depth, inString := 0, false
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case inString && c == '\\':
			i++
		case c == '"':
			inString = !inString
		case inString:
		case c == '{', c == '[':
			if depth++; depth > limit {
				return true
			}
		case c == '}', c == ']':
			depth--
		}
	}
	return false
}

// Has reports whether name is present with a value other than null. The
// accessors read a null claim as absent too.
func (c Claims) Has(name string) bool {
	raw, ok := c[name]
	return ok && !bytes.Equal(raw, []byte("null"))
}

// String returns a string claim. An absent one is "" with present false.
func (c Claims) String(name string) (value string, present bool, err error) {
	if !c.Has(name) {
		return "", false, nil
	}
	if err := json.Unmarshal(c[name], &value); err != nil {
		return "", true, fmt.Errorf("%w: %s is not a string", ErrClaimType, name)
	}
	return value, true, nil
}

// Audience returns aud, a string or an array of strings, under the rules
// of [DecodeAudience].
func (c Claims) Audience() ([]string, error) {
	aud, err := DecodeAudience(c["aud"])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrClaimType, err)
	}
	return aud, nil
}

// Time returns a NumericDate claim such as exp, nbf or iat, under the rules
// of [ParseNumericDate].
func (c Claims) Time(name string) (at time.Time, present bool, err error) {
	at, present, err = ParseNumericDate(c[name])
	if err != nil {
		return time.Time{}, present, fmt.Errorf("%s: %w", name, err)
	}
	return at, present, nil
}

// maxNumericDate (9999-12-31T23:59:59Z) bounds a NumericDate before it is
// converted to an integer, so an absurd value cannot overflow.
const maxNumericDate = 253402300799

// ParseNumericDate decodes an RFC 7519 §2 NumericDate, which may carry a
// fraction. Absent or JSON null reports present=false; a non-number, or a
// value that is not positive or lies past year 9999, is an [ErrClaimType].
func ParseNumericDate(raw json.RawMessage) (at time.Time, present bool, err error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return time.Time{}, false, nil
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil {
		return time.Time{}, true, fmt.Errorf("%w: NumericDate is not a number", ErrClaimType)
	}
	if f <= 0 || f > maxNumericDate {
		return time.Time{}, true, fmt.Errorf("%w: NumericDate out of range", ErrClaimType)
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), true, nil
}
