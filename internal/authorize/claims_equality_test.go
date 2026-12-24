package authorize_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
)

type namedString string

type ownJSON struct {
	raw string
	err error
}

func (o ownJSON) MarshalJSON() ([]byte, error) { return []byte(o.raw), o.err }

// allows asks for want as value and as one of values.
func allows(t *testing.T, want string, claim any) bool {
	t.Helper()
	var got [2]bool
	for i, member := range []string{`{"value":` + want + `}`, `{"values":["another",` + want + `]}`} {
		req, err := authorize.ParseClaimsRequest(`{"id_token":{"c":` + member + `}}`)
		if err != nil {
			t.Fatalf("ParseClaimsRequest(%s): %v", member, err)
		}
		spec, _ := req.IDTokenSpec("c")
		got[i] = spec.Allows(claim)
	}
	if got[0] != got[1] {
		t.Errorf("%T(%v) for %s: value %t, values %t", claim, claim, want, got[0], got[1])
	}
	return got[0]
}

// TestClaimSpec_Allows_AnyGoType holds the comparison to the JSON of a claim,
// whatever Go type the user store returned.
//
// Spec: OIDC Core 1.0 §5.5.1.
func TestClaimSpec_Allows_AnyGoType(t *testing.T) {
	t.Parallel()

	text := "x"
	for _, tc := range []struct {
		name  string
		claim any
		want  string
		match bool
	}{
		{"strings", []string{"x"}, `["x"]`, true},
		{"strings in another order", []string{"x", "y"}, `["y","x"]`, false},
		{"strings, one of them", []string{"x", "y"}, `"x"`, false},
		{"named string", namedString("x"), `"x"`, true},
		{"named string, other", namedString("y"), `"x"`, false},
		{"pointer", &text, `"x"`, true},
		{"raw", json.RawMessage(`"\u0078"`), `"x"`, true},
		{"raw, member order and number spelling", json.RawMessage(`{"b":[1.0,1e2],"a":"x"}`), `{"a":"x","b":[1,100]}`, true},
		{"raw, a member more", json.RawMessage(`{"a":"x","b":1}`), `{"a":"x"}`, false},
		{"raw, a null member is not an absent one", json.RawMessage(`{"a":"x","b":null}`), `{"a":"x"}`, false},
		{"raw number is not a string", json.RawMessage(`1`), `"1"`, false},
		{"own marshaler", ownJSON{raw: `{"a":1}`}, `{"a":1.0}`, true},
		{"plain list with a typed one", map[string]any{"a": []string{"x"}}, `{"a":["x"]}`, true},
		{"float32 as it is written", float32(0.1), `0.1`, true},
		{"large integers", []uint64{18446744073709551615}, `[18446744073709551615]`, true},
		{"large integers, neighbour", []uint64{18446744073709551615}, `[18446744073709551614]`, false},
		{"float64 that lost a digit", float64(9007199254740992), `9007199254740993`, true},
		{"no JSON", ownJSON{raw: `"x"`, err: errors.New("no answer")}, `"x"`, false},
	} {
		if got := allows(t, tc.want, tc.claim); got != tc.match {
			t.Errorf("%s: %T for %s = %t, want %t", tc.name, tc.claim, tc.want, got, tc.match)
		}
	}
}
