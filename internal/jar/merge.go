package jar

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// mergeIgnoredClaims is the set of registered JWT claims [Merge] does
// not project onto the wire form. The members are JOSE machinery, not
// authorization parameters; ignoring them keeps an attacker from using
// a "jti" or "iat" claim to inject an unexpected request parameter.
//
//nolint:gochecknoglobals // closed allow-list, intentional package state.
var mergeIgnoredClaims = map[string]struct{}{
	"iss":         {},
	"aud":         {},
	"exp":         {},
	"nbf":         {},
	"iat":         {},
	"jti":         {},
	"client_id":   {},
	"request":     {},
	"request_uri": {},
}

// mergeJSONClaims is the set of authorization parameters whose canonical
// wire form is a JSON document. When carried inside a request object
// they arrive as decoded structures (map / slice); the merge step
// re-encodes them so the downstream form-level parser receives the same
// bytes it would have seen on the unsigned wire.
//
//   - "claims" — OIDC Core 1.0 §5.5, JSON object.
//   - "authorization_details" — RFC 9396 §2, JSON array of objects.
//
//nolint:gochecknoglobals // closed allow-list, intentional package state.
var mergeJSONClaims = map[string]struct{}{
	"claims":                {},
	"authorization_details": {},
}

// mergeListClaims is the set of parameters whose wire form is a
// space-separated list, so a request object may carry them as an array.
//
//nolint:gochecknoglobals // closed allow-list, intentional package state.
var mergeListClaims = map[string]struct{}{
	"scope":      {},
	"prompt":     {},
	"acr_values": {},
	"ui_locales": {},
}

// MergeMode selects which parameter set [Merge] hands to the parser.
type MergeMode int

const (
	// MergeOverlay is OIDC Core 1.0 §6.3.3: the request object's
	// parameters override the wire values of the same name, and a wire
	// parameter the object does not carry is kept.
	MergeOverlay MergeMode = iota
	// MergeObjectOnly is RFC 9101 §6.3: only the request object's
	// parameters are used. Every wire parameter except client_id is
	// dropped, so an unsigned value cannot ride along with a signed
	// request.
	MergeObjectOnly
)

// Merge projects the verified [Object]'s claims onto a fresh
// [url.Values] suitable for the existing authorize parser, starting from
// the wire values under [MergeOverlay] and from nothing under
// [MergeObjectOnly]. In both modes:
//
//   - Every authorization parameter inside the request object overrides
//     the wire-level value of the same name.
//   - "request" / "request_uri" inside the request object are forbidden;
//     [Verifier.Verify] already rejects them, but Merge re-checks for
//     defence in depth.
//   - "client_id" MUST agree between the wire and the request object.
//     A missing "client_id" inside the JWT is acceptable (the wire value
//     stands), but a present-and-different value is an error.
//
// Merge does NOT validate the merged result; that is the authorize
// parser's job.
func Merge(wire url.Values, obj *Object, mode MergeMode) (url.Values, error) {
	if obj == nil {
		return nil, fmt.Errorf("%w: nil object", ErrParse)
	}
	if _, has := obj.Claims["request"]; has {
		return nil, ErrNestedRequest
	}
	if _, has := obj.Claims["request_uri"]; has {
		return nil, ErrNestedRequest
	}
	if err := assertClientIDAgrees(wire, obj); err != nil {
		return nil, err
	}
	out := make(url.Values, len(obj.Claims))
	if mode == MergeOverlay {
		out = CloneValues(wire)
		// "request" / "request_uri" on the wire are stripped; the merged
		// values are presented to the authorize parser as if the request
		// arrived in the clear.
		out.Del("request")
		out.Del("request_uri")
	}
	for name, raw := range obj.Claims {
		if err := projectClaim(out, name, raw); err != nil {
			return nil, err
		}
	}
	// The wire client_id always wins after the merge: even if the
	// request object carried a matching client_id, we re-stamp the
	// trusted wire value so the downstream parser sees a single
	// authoritative source.
	if id := wire.Get("client_id"); id != "" {
		out.Set("client_id", id)
	}
	return out, nil
}

// projectClaim lowers one request-object claim onto out, following the
// ignore-list / JSON-reencode / stringify rules documented on [Merge].
// Extracted so Merge's loop body stays under the linter's cognitive-
// complexity budget; behavior is unchanged.
func projectClaim(out url.Values, name string, raw any) error {
	if _, ignored := mergeIgnoredClaims[name]; ignored {
		return nil
	}
	if _, isJSON := mergeJSONClaims[name]; isJSON {
		// "claims" / "authorization_details" arrive inside the
		// request object as decoded JSON shapes (map / slice); the
		// downstream form-level parser expects the canonical JSON
		// document, so re-encode rather than passing the structure
		// through stringifyClaim (which only flattens primitives).
		encoded, err := json.Marshal(raw)
		if err != nil {
			return fmt.Errorf("%w: claim %q is not JSON-encodable: %w", ErrParse, name, err)
		}
		out.Set(name, string(encoded))
		return nil
	}
	s, ok := stringifyClaim(raw)
	if values, isArray := raw.([]any); isArray {
		if _, isList := mergeListClaims[name]; isList {
			s, ok = joinStringArray(values)
		}
	}
	if !ok {
		// A claim shape the projector cannot lower onto a query
		// string is a programming bug on the RP side, not a
		// signature failure. Surface it as a parse error so the
		// HTTP layer returns invalid_request_object rather than
		// silently dropping the value.
		return fmt.Errorf("%w: claim %q has unsupported shape %T", ErrParse, name, raw)
	}
	out.Set(name, s)
	return nil
}

// assertClientIDAgrees enforces RFC 9101 §6.1 client_id matching. A
// missing "client_id" inside the JWT is permitted: the wire value is
// authoritative. An empty wire value is permitted too (the request
// object stands in), but a present-and-different value is a hard
// rejection.
func assertClientIDAgrees(wire url.Values, obj *Object) error {
	wireID := wire.Get("client_id")
	objID, _ := obj.Claims["client_id"].(string)
	if objID == "" {
		return nil
	}
	if wireID != "" && wireID != objID {
		return fmt.Errorf("%w: wire=%q jwt=%q", ErrClientIDMismatch, wireID, objID)
	}
	return nil
}

// CloneValues returns a deep copy of in so callers can mutate the
// returned value without aliasing the caller's slice headers. The result
// is never nil.
func CloneValues(in url.Values) url.Values {
	out := make(url.Values, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// stringifyClaim lowers a JSON claim value onto the wire-string form
// the authorize parser expects. The function accepts the shapes RFC
// 9101 admits at this layer:
//
//   - string: copied verbatim.
//   - json.Number: encoded as the canonical decimal form (matches
//     [strconv.FormatInt] / [strconv.FormatFloat]).
//   - bool: encoded as "true" / "false".
//
// Any other shape returns ok=false so the caller can surface a typed
// error. Arrays are the caller's: only [mergeListClaims] may carry one.
func stringifyClaim(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case int:
		return strconv.Itoa(x), true
	}
	return "", false
}

// joinStringArray returns a space-joined string when every element is
// a string. Mixed-type arrays fail with ok=false so the caller surfaces
// a typed error rather than silently dropping the values.
func joinStringArray(values []any) (string, bool) {
	parts := make([]string, 0, len(values))
	for _, raw := range values {
		s, ok := raw.(string)
		if !ok {
			return "", false
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " "), true
}
