package assertiongrant_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/assertiongrant"
)

// TestVerify_RefusesSubjectThatIsNotUnicode pins that two subjects an issuer
// tells apart are not read as one: the decoder turns both into U+FFFD.
func TestVerify_RefusesSubjectThatIsNotUnicode(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, sub := range []string{`a\ud800`, `a\udc00`, "a\xff"} {
		a := baseAssertion(assertiongrant.ProfileJWT, f.key)
		a.body = fmt.Appendf(nil, `{"iss":%q,"sub":"%s","aud":%q,"exp":%d,"iat":%d,"jti":"jti-uni"}`,
			a.claims["iss"], sub, opIssuer, testNow.Add(2*time.Minute).Unix(), testNow.Unix())
		res, err := f.verifier.Verify(t.Context(), sign(t, a), baseClient())
		if got := reasonOf(err); got != assertiongrant.ReasonParse {
			t.Errorf("sub %q: %v (reason %q, result %+v), want reason %q", sub, err, got, res, assertiongrant.ReasonParse)
		}
	}
}

// TestVerify_RefusesRepeatedMembers pins that an assertion naming a member
// twice is refused, at the top level and inside cnf: the issuer's own JSON
// stack and this one may disagree on which value counts.
func TestVerify_RefusesRepeatedMembers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	client := baseClient()
	client.Binding.DPoPJKT = "jkt-1"
	body := func(extra string) []byte {
		return fmt.Appendf(nil, `{"iss":%q,"sub":"user-1","aud":%q,"client_id":%q,"exp":%d,"iat":%d,"jti":"jti-dup","scope":"read"%s}`,
			jagIss, opIssuer, clientID, testNow.Add(2*time.Minute).Unix(), testNow.Unix(), extra)
	}
	for _, tc := range []struct {
		name  string
		extra string
		want  assertiongrant.Reason
	}{
		{"matching cnf", `,"cnf":{"jkt":"jkt-1"}`, ""},
		{"repeated sub", `,"sub":"user-2"`, assertiongrant.ReasonParse},
		{"repeated sub, escaped", `,"\u0073ub":"user-2"`, assertiongrant.ReasonParse},
		{"sub with a lone surrogate", `,"act":{"sub":"\ud800"}`, assertiongrant.ReasonParse},
		{"byte that is not UTF-8", ",\"act\":{\"sub\":\"\xff\"}", assertiongrant.ReasonParse},
		{"surrogate pair", `,"act":{"sub":"\ud83d\ude00"}`, ""},
		{"repeated cnf member", `,"cnf":{"jkt":"other","jkt":"jkt-1"}`, assertiongrant.ReasonIDJAG},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := baseAssertion(assertiongrant.ProfileIDJAG, f.key)
			a.body = body(tc.extra)
			_, err := f.verifier.Verify(t.Context(), sign(t, a), client)
			if got := reasonOf(err); got != tc.want || (err != nil) != (tc.want != "") {
				t.Fatalf("Verify: %v (reason %q), want reason %q", err, got, tc.want)
			}
		})
	}
}
