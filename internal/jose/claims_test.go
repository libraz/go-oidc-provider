package jose_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// TestDecodeClaims pins the strict reading of a claims set.
//
// Tracks: CVE-2026-141587 — an issuer was read case-insensitively to choose
// the keys and by exact name afterwards, so iss and ISS named two issuers.
func TestDecodeClaims(t *testing.T) {
	t.Parallel()

	nested := func(depth int) string {
		return `{"a":` + strings.Repeat("[", depth-1) + strings.Repeat("]", depth-1) + `}`
	}
	for _, tc := range []struct {
		name, in string
		want     error
	}{
		{name: "empty object", in: `{}`},
		{name: "surrounding space", in: " {\"a\": 1}\n"},
		{name: "case variants are distinct", in: `{"iss":"a","ISS":"b"}`},
		{name: "nested duplicate is left to the nested decode", in: `{"cnf":{"jkt":"a","jkt":"b"}}`},
		{name: "deepest allowed", in: nested(jose.MaxClaimsDepth)},
		{name: "brackets inside a string", in: `{"a":"` + strings.Repeat(`[{\"`, 100) + `"}`},
		{name: "duplicate", in: `{"iss":"a","iss":"b"}`, want: jose.ErrDuplicateClaim},
		{name: "duplicate by escape", in: `{"iss":"a","\u0069ss":"b"}`, want: jose.ErrDuplicateClaim},
		{name: "duplicate null", in: `{"iss":null,"iss":"b"}`, want: jose.ErrDuplicateClaim},
		{name: "too deep", in: nested(jose.MaxClaimsDepth + 1), want: jose.ErrClaimsMalformed},
		{name: "far too deep", in: strings.Repeat(`{"a":`, 100000), want: jose.ErrClaimsMalformed},
		{name: "too large", in: `{"a":"` + strings.Repeat("x", jose.MaxClaimsSize) + `"}`, want: jose.ErrClaimsMalformed},
		{name: "empty", in: ``, want: jose.ErrClaimsMalformed},
		{name: "null", in: `null`, want: jose.ErrClaimsMalformed},
		{name: "array", in: `[]`, want: jose.ErrClaimsMalformed},
		{name: "string", in: `"a"`, want: jose.ErrClaimsMalformed},
		{name: "unterminated", in: `{"a":1`, want: jose.ErrClaimsMalformed},
		{name: "trailing comma", in: `{"a":1,}`, want: jose.ErrClaimsMalformed},
		{name: "missing comma", in: `{"a":1 "b":2}`, want: jose.ErrClaimsMalformed},
		{name: "second object", in: `{} {}`, want: jose.ErrClaimsMalformed},
		{name: "trailing garbage", in: `{}x`, want: jose.ErrClaimsMalformed},
		{name: "invalid UTF-8", in: "{\"a\":\"\xff\"}", want: jose.ErrClaimsMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			claims, err := jose.DecodeClaims([]byte(tc.in))
			if tc.want == nil {
				if err != nil || claims == nil {
					t.Fatalf("DecodeClaims = %v, %v; want claims", claims, err)
				}
				return
			}
			if !errors.Is(err, tc.want) || !errors.Is(err, jose.ErrClaimsMalformed) || claims != nil {
				t.Fatalf("DecodeClaims = %v, %v; want %v", claims, err, tc.want)
			}
		})
	}
}

func TestClaimsAccessors(t *testing.T) {
	t.Parallel()

	claims, err := jose.DecodeClaims([]byte(`{
		"iss":"https://a.example","ISS":"https://b.example","sub":7,"nul":null,"empty":"",
		"aud":["x","y"],"exp":1700000000.5,"nbf":"soon","iat":1e300,
		"big":123456789012345678901234567890
	}`))
	if err != nil {
		t.Fatalf("DecodeClaims: %v", err)
	}
	for _, tc := range []struct {
		name, want string
		present    bool
		err        error
	}{
		{name: "iss", want: "https://a.example", present: true},
		{name: "Iss"},
		{name: "nul"},
		{name: "empty", present: true},
		{name: "sub", present: true, err: jose.ErrClaimType},
	} {
		got, present, err := claims.String(tc.name)
		if got != tc.want || present != tc.present || !errors.Is(err, tc.err) {
			t.Errorf("String(%s) = %q, %t, %v; want %q, %t, %v", tc.name, got, present, err, tc.want, tc.present, tc.err)
		}
	}
	if aud, err := claims.Audience(); err != nil || !slices.Equal(aud, []string{"x", "y"}) {
		t.Errorf("Audience = %v, %v", aud, err)
	}
	if _, err := (jose.Claims{"aud": json.RawMessage(`[1]`)}).Audience(); !errors.Is(err, jose.ErrClaimType) {
		t.Errorf("Audience of a number = %v, want ErrClaimType", err)
	}
	if at, present, err := claims.Time("exp"); err != nil || !present || !at.Equal(time.Unix(1700000000, 5e8)) {
		t.Errorf("Time(exp) = %v, %t, %v", at, present, err)
	}
	for _, name := range []string{"nbf", "iat"} {
		if _, present, err := claims.Time(name); !present || !errors.Is(err, jose.ErrClaimType) {
			t.Errorf("Time(%s) present = %t, err = %v; want ErrClaimType", name, present, err)
		}
	}
	if _, present, err := claims.Time("absent"); present || err != nil {
		t.Errorf("Time(absent) = %t, %v", present, err)
	}
	if got := string(claims["big"]); got != "123456789012345678901234567890" {
		t.Errorf("big = %s, want its digits kept", got)
	}
}

// FuzzDecodeClaims pins that an accepted payload is one encoding/json reads
// as the same set of members, and that a refusal carries the sentinel.
func FuzzDecodeClaims(f *testing.F) {
	for _, seed := range []string{
		`{"iss":"a","ISS":"b"}`, `{"iss":"a","iss":"b"}`, `{"exp":1e400}`,
		`{"a":[[[{}]]]}`, `{"a":"\ud800"}`, `null`, `{} {}`, `{"a":1,}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		claims, err := jose.DecodeClaims(payload)
		if err != nil {
			if !errors.Is(err, jose.ErrClaimsMalformed) || claims != nil {
				t.Fatalf("DecodeClaims = %v, %v; want nil and ErrClaimsMalformed", claims, err)
			}
			return
		}
		var reference map[string]json.RawMessage
		if err := json.Unmarshal(payload, &reference); err != nil {
			t.Fatalf("accepted a payload encoding/json refuses: %v", err)
		}
		if len(reference) != len(claims) {
			t.Fatalf("members = %d, want %d", len(claims), len(reference))
		}
		for name, want := range reference {
			if string(claims[name]) != string(want) {
				t.Fatalf("member %q = %s, want %s", name, claims[name], want)
			}
		}
	})
}
