package assertiongrant_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/assertiongrant"
)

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
