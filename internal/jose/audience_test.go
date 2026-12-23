package jose_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

func TestDecodeAudience(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		raw     string
		want    []string
		wantErr bool
	}{
		{"absent", "", nil, false},
		{"null", "null", nil, false},
		{"empty string", `""`, nil, false},
		{"single", `"rp"`, []string{"rp"}, false},
		{"array", `["a","b"]`, []string{"a", "b"}, false},
		{"empty array", `[]`, nil, false},
		{"array keeps empty element", `["a",""]`, []string{"a", ""}, false},
		{"number", `5`, nil, true},
		{"object", `{}`, nil, true},
		{"mixed array", `["a",5]`, nil, true},
		{"null element", `["a",null]`, nil, true},
		{"only a null element", `[null]`, nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := jose.DecodeAudience(json.RawMessage(tc.raw))
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsTypJWT(t *testing.T) {
	t.Parallel()
	cases := []struct {
		typ  string
		want bool
	}{
		{"JWT", true},
		{"jwt", true},
		{"Jwt", true},
		{"application/JWT", true},
		{"at+jwt", false},
		{"", false},
		{"JWT ", false},
	}
	for _, tc := range cases {
		if got := jose.IsTypJWT(tc.typ); got != tc.want {
			t.Errorf("IsTypJWT(%q) = %v, want %v", tc.typ, got, tc.want)
		}
	}
}

func TestIsTyp(t *testing.T) {
	t.Parallel()
	const want = jose.TypClientAuthentication
	for _, tc := range []struct {
		typ  any
		want bool
	}{
		{want, true},
		{"CLIENT-Authentication+JWT", true},
		{"application/" + want, true},
		{"Application/" + want, true},
		{"application/application/" + want, false},
		{"text/" + want, false},
		{"JWT", false},
		{want + " ", false},
		{"application/", false},
		{"", false},
		{nil, false},
		{1, false},
		{[]any{want}, false},
	} {
		if got := jose.IsTyp(tc.typ, want); got != tc.want {
			t.Errorf("IsTyp(%#v) = %v, want %v", tc.typ, got, tc.want)
		}
	}
}
