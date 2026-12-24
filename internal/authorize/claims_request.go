package authorize

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/authorizationdetails"
	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/internal/jose"
	"github.com/libraz/go-oidc-provider/internal/jsontext"
)

const maxClaimsRequestBytes = 16 * 1024

// ClaimsRequest is the parsed view of the OIDC Core 1.0 §5.5 "claims"
// request parameter. The wire form is a JSON object with optional
// "userinfo" and "id_token" top-level members; this struct exposes those
// two locations as Go maps keyed by claim name.
//
// A nil *ClaimsRequest means the wire form omitted the parameter
// entirely. An empty (non-nil) value means the parameter parsed but
// requested zero claims, which the projector treats identically to
// "omitted" — the distinction exists only so the discovery
// advertisement and the parser surface line up.
type ClaimsRequest struct {
	// IDToken is the parsed value of the top-level "id_token" member.
	// Keys are claim names (RFC 7519 / OIDC Core §5.1) verbatim,
	// including any optional language tag suffix ("name#ja-JP").
	IDToken map[string]ClaimSpec `json:"id_token,omitempty"`

	// UserInfo is the parsed value of the top-level "userinfo" member.
	UserInfo map[string]ClaimSpec `json:"userinfo,omitempty"`
}

// ClaimSpec is the parsed value of a single entry in a ClaimsRequest
// map. The wire form per OIDC Core §5.5.1 is either JSON null (voluntary
// request, no constraints) or a JSON object with optional "essential",
// "value", and "values" members.
type ClaimSpec struct {
	// Essential reports whether the wire form set "essential": true.
	// Per OIDC Core §5.5.1, an essential request asks the OP to MUST
	// attempt to provide the claim, but the spec stops short of
	// promising the claim will be present — the library renders this
	// as "omit on absent".
	Essential bool `json:"essential,omitempty"`

	// Value is the wire form's "value" member. The claims projector
	// uses it as a "MUST equal" constraint when present. Stored as
	// any so JSON numeric / string / bool inputs round-trip without
	// the parser having to commit to a Go type.
	Value any `json:"value,omitempty"`

	// Values is the wire form's "values" member. The claims projector
	// uses it as a "MUST be one of" constraint when present.
	Values []any `json:"values,omitempty"`
}

// HasIDToken reports whether the request asked for the named claim
// under id_token.
func (c *ClaimsRequest) HasIDToken(name string) bool {
	if c == nil {
		return false
	}
	_, ok := c.IDToken[name]
	return ok
}

// HasUserInfo reports whether the request asked for the named claim
// under userinfo.
func (c *ClaimsRequest) HasUserInfo(name string) bool {
	if c == nil {
		return false
	}
	_, ok := c.UserInfo[name]
	return ok
}

// wellFormedNames reports whether no claim name holds a control character. A
// name is an identifier, so the rule of a plain request parameter applies to it
// and not the one for text inside JSON.
func (c *ClaimsRequest) wellFormedNames() bool {
	if c == nil {
		return true
	}
	for _, location := range []map[string]ClaimSpec{c.IDToken, c.UserInfo} {
		for name := range location {
			if !httpx.WellFormedParameter("claim_name", name) {
				return false
			}
		}
	}
	return true
}

// IDTokenSpec returns the ClaimSpec stored under id_token for name and
// reports whether the entry exists. The returned spec is a copy; the
// caller may not mutate the underlying Value/Values payload (the
// parser already detached it from the JSON decoder buffer).
func (c *ClaimsRequest) IDTokenSpec(name string) (ClaimSpec, bool) {
	if c == nil {
		return ClaimSpec{}, false
	}
	spec, ok := c.IDToken[name]
	return spec, ok
}

// UserInfoSpec mirrors [ClaimsRequest.IDTokenSpec] for the userinfo
// projection.
func (c *ClaimsRequest) UserInfoSpec(name string) (ClaimSpec, bool) {
	if c == nil {
		return ClaimSpec{}, false
	}
	spec, ok := c.UserInfo[name]
	return spec, ok
}

// Allows reports whether v satisfies the spec's value/values
// constraint. A spec with no Value and no Values accepts any v. When
// both are present (the spec is silent on the combination) the
// projector treats them as conjunction: v MUST equal Value AND v
// MUST be in Values. The comparison is JSON-equality: v matches when its
// JSON has the same value as the requested one, whatever Go type holds
// it, with numbers compared by numeric value and member order ignored.
func (s ClaimSpec) Allows(v any) bool {
	if s.Value == nil && len(s.Values) == 0 {
		return true
	}
	matches := matcher(v)
	return (s.Value == nil || matches(s.Value)) &&
		(len(s.Values) == 0 || slices.ContainsFunc(s.Values, matches))
}

// matcher returns the comparison of a requested value with v. [jsonEqual] comes
// first because it knows the Go type of a number: a float64 that lost the last
// digits of a large integer still matches that integer.
func matcher(v any) func(requested any) bool {
	canonical := func(v any) []map[string]any {
		return authorizationdetails.Canonical([]map[string]any{{"": v}})
	}
	var claim []map[string]any // nil without usable JSON, which equals nothing
	if text, err := jsontext.Encode(v); err == nil {
		if decoded, err := decodeJSONAny(text); err == nil {
			claim = canonical(decoded)
		}
	}
	return func(requested any) bool {
		return jsonEqual(requested, v) || reflect.DeepEqual(canonical(requested), claim)
	}
}

// ParseClaimsRequest parses the wire form of the OIDC Core §5.5
// "claims" parameter. An empty input returns (nil, nil) so the caller
// can treat "absent" identically. A malformed JSON document, or a
// document whose top-level shape is not an object, returns
// [ErrClaimsRequestInvalid].
//
// Top-level keys other than "userinfo" / "id_token" are silently
// ignored per §5.5 ("MAY be supplemented by additional members");
// per-claim entries that are neither null nor a JSON object are
// rejected so the parser can refuse a clearly malformed wire form
// without leaking the reason to the redirect channel. Member names follow
// [jose.DecodeClaims] at every level: exact case, none repeated.
func ParseClaimsRequest(raw string) (*ClaimsRequest, error) {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 {
		return nil, nil //nolint:nilnil // documented contract: absent parameter
	}
	if len(trimmed) > maxClaimsRequestBytes {
		return nil, ErrClaimsRequestInvalid
	}
	top, err := jose.DecodeClaims(trimmed)
	if err != nil {
		return nil, ErrClaimsRequestInvalid
	}
	out := &ClaimsRequest{}
	idToken, err := parseClaimsLocation(top["id_token"])
	if err != nil {
		return nil, err
	}
	userInfo, err := parseClaimsLocation(top["userinfo"])
	if err != nil {
		return nil, err
	}
	out.IDToken = idToken
	out.UserInfo = userInfo
	if len(out.IDToken) == 0 && len(out.UserInfo) == 0 {
		// Both members absent or empty: treat as "no claims requested"
		// but still hand back the non-nil shell so the caller can
		// distinguish "parameter absent" (nil) from "parameter present
		// but empty" — the projector behaves identically either way,
		// but the discovery / audit layers may want the signal.
		return out, nil
	}
	return out, nil
}

// parseClaimsLocation parses one of the top-level "userinfo" or
// "id_token" members. A nil RawMessage means the member was absent
// (returns nil map, no error). A literal JSON null also returns nil
// map. Any other non-object value is rejected.
func parseClaimsLocation(raw json.RawMessage) (map[string]ClaimSpec, error) {
	if len(raw) == 0 {
		return nil, nil //nolint:nilnil // documented contract: absent member
	}
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, nil //nolint:nilnil // documented contract: literal JSON null
	}
	entries, err := jose.DecodeClaims(trimmed)
	if err != nil {
		return nil, ErrClaimsRequestInvalid
	}
	if len(entries) == 0 {
		return nil, nil //nolint:nilnil // documented contract: empty object
	}
	out := make(map[string]ClaimSpec, len(entries))
	for name, body := range entries {
		spec, err := parseClaimSpec(body)
		if err != nil {
			return nil, err
		}
		out[name] = spec
	}
	return out, nil
}

// parseClaimSpec parses one entry's body. A literal null means
// "voluntary, no constraint" (returns the zero ClaimSpec). A JSON
// object is decoded by hand so we can keep Value / Values as any and
// preserve numeric precision via json.Number on the wire side.
func parseClaimSpec(raw json.RawMessage) (ClaimSpec, error) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return ClaimSpec{}, nil
	}
	body, err := jose.DecodeClaims(trimmed)
	if err != nil {
		return ClaimSpec{}, ErrClaimsRequestInvalid
	}
	spec := ClaimSpec{}
	if raw, ok := body["essential"]; ok {
		if err := json.Unmarshal(raw, &spec.Essential); err != nil {
			return ClaimSpec{}, ErrClaimsRequestInvalid
		}
	}
	if raw, ok := body["value"]; ok {
		v, err := decodeJSONAny(raw)
		if err != nil {
			return ClaimSpec{}, ErrClaimsRequestInvalid
		}
		spec.Value = v
	}
	if raw, ok := body["values"]; ok {
		values, err := parseClaimValues(raw)
		if err != nil {
			return ClaimSpec{}, ErrClaimsRequestInvalid
		}
		spec.Values = values
	}
	return spec, nil
}

func parseClaimValues(raw json.RawMessage) ([]any, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, item := range items {
		v, err := decodeJSONAny(item)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// decodeJSONAny turns a JSON value into a Go any with json.Number
// preserved (so the projector can compare integer / fractional values
// without precision loss). Used for both ClaimSpec.Value and each
// element of ClaimSpec.Values.
func decodeJSONAny(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// jsonEqual compares a requested value with a claim held in the plain Go
// types of JSON; [matcher] covers every other type. Numbers
// compare by canonical numeric value across every Go representation a
// JSON number can arrive in (see [asJSONNumber]); strings and bools by
// Go equality; slices and maps element-wise. Values of different JSON
// kinds always disagree.
//
//nolint:gocognit,cyclop // exhaustive type switch over JSON shapes
func jsonEqual(a, b any) bool {
	if an, ok := asJSONNumber(a); ok {
		bn, ok := asJSONNumber(b)
		return ok && an.equal(bn)
	}
	switch av := a.(type) {
	case string:
		bv, ok := b.(string)
		return ok && av == bv
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	case nil:
		return b == nil
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !jsonEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, val := range av {
			other, found := bv[k]
			if !found || !jsonEqual(val, other) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// jsonNumber is the canonical numeric view [jsonEqual] compares. An
// integral value keeps its exact int64 form so two large integers that
// share one float64 rounding still disagree; anything else (fractional
// literals, magnitudes beyond int64) falls back to the float64
// round-trip.
type jsonNumber struct {
	i     int64
	f     float64
	isInt bool
}

// equal reports whether the two canonical views describe the same JSON
// number. Two integral views compare exactly; a mixed pair compares on
// the float64 side, which is what lets a json.Number request value
// match a float64 the embedder's store round-tripped through
// encoding/json.
func (n jsonNumber) equal(other jsonNumber) bool {
	if n.isInt && other.isInt {
		return n.i == other.i
	}
	return n.f == other.f
}

// asJSONNumber returns the canonical numeric view of v and reports
// whether v is a number at all. The accepted set spans both sides of
// the comparison: json.Number as produced by this package's UseNumber
// parsing, and the sized integer / floating-point types an embedder's
// store returns for a numeric claim.
//
//nolint:cyclop // flat enumeration of Go's numeric representations
func asJSONNumber(v any) (jsonNumber, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return intJSONNumber(i), true
		}
		f, err := n.Float64()
		if err != nil {
			return jsonNumber{}, false
		}
		return jsonNumber{f: f}, true
	case int:
		return intJSONNumber(int64(n)), true
	case int8:
		return intJSONNumber(int64(n)), true
	case int16:
		return intJSONNumber(int64(n)), true
	case int32:
		return intJSONNumber(int64(n)), true
	case int64:
		return intJSONNumber(n), true
	case uint:
		return uintJSONNumber(uint64(n)), true
	case uint8:
		return intJSONNumber(int64(n)), true
	case uint16:
		return intJSONNumber(int64(n)), true
	case uint32:
		return intJSONNumber(int64(n)), true
	case uint64:
		return uintJSONNumber(n), true
	case float32:
		return jsonNumber{f: float64(n)}, true
	case float64:
		return jsonNumber{f: n}, true
	default:
		return jsonNumber{}, false
	}
}

// intJSONNumber builds the canonical view of an integral value, keeping
// the float64 projection alongside it for comparisons against a
// fractional counterpart.
func intJSONNumber(i int64) jsonNumber {
	return jsonNumber{i: i, f: float64(i), isInt: true}
}

// uintJSONNumber builds the canonical view of an unsigned value,
// degrading to the float64 form for magnitudes int64 cannot hold.
func uintJSONNumber(u uint64) jsonNumber {
	if u <= math.MaxInt64 {
		return intJSONNumber(int64(u))
	}
	return jsonNumber{f: float64(u)}
}

// CloneClaimsRequest returns a deep copy of c suitable for handing to
// downstream code that may mutate the maps. A nil receiver returns nil.
func CloneClaimsRequest(c *ClaimsRequest) *ClaimsRequest {
	if c == nil {
		return nil
	}
	return &ClaimsRequest{
		IDToken:  cloneClaimSpecMap(c.IDToken),
		UserInfo: cloneClaimSpecMap(c.UserInfo),
	}
}

func cloneClaimSpecMap(in map[string]ClaimSpec) map[string]ClaimSpec {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]ClaimSpec, len(in))
	for k, v := range in {
		out[k] = ClaimSpec{
			Essential: v.Essential,
			Value:     v.Value,
			Values:    slices.Clone(v.Values),
		}
	}
	return out
}
