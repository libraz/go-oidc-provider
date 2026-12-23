package op_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// assertionJWK returns a P-256 JWK with the given kid and extra members, which
// start with a comma when not empty.
func assertionJWK(kid, extra string) string {
	return fmt.Sprintf(`{"kty":"EC","crv":"P-256","kid":%q,`+
		`"x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"%s}`, kid, extra)
}

// TestWithJWTBearerGrant_InlineJWKS pins that op.New refuses an inline issuer
// key the OP could not honour, instead of dropping it, and names that key.
func TestWithJWTBearerGrant_InlineJWKS(t *testing.T) {
	t.Parallel()

	good := assertionJWK("good", `,"use":"sig"`)
	signOnly := assertionJWK("sign-only", `,"key_ops":["sign"]`)
	encryption := assertionJWK("enc", `,"use":"enc"`)
	for name, tc := range map[string]struct {
		keys []string
		// want lists what the error has to name; empty means accepted.
		want []string
	}{
		"private operation only":          {[]string{signOnly}, []string{"Issuers[0].JWKS", `"sign-only"`, "key_ops"}},
		"private operation beside a good": {[]string{good, signOnly}, []string{"Issuers[0].JWKS", `"sign-only"`, "key_ops"}},
		"use contradicts key_ops":         {[]string{good, assertionJWK("odd", `,"use":"enc","key_ops":["verify"]`)}, []string{`"odd"`, "key_ops"}},
		"private key beside a good":       {[]string{good, assertionJWK("priv", `,"d":"870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE"`)}, []string{"Issuers[0].JWKS", "public"}},
		"symmetric key beside a good":     {[]string{good, `{"kty":"oct","k":"c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0"}`}, []string{"Issuers[0].JWKS", "public"}},
		"more keys than the OP reads":     {slices.Repeat([]string{good}, 1000), []string{"Issuers[0].JWKS", "limit"}},
		"encryption key only":             {[]string{encryption}, []string{"Issuers[0].JWKS", "signature"}},
		"good":                            {[]string{good}, nil},
		"verify operation":                {[]string{assertionJWK("v", `,"key_ops":["verify"]`)}, nil},
		"no use and no key_ops":           {[]string{assertionJWK("bare", "")}, nil},
		"encryption key beside a good":    {[]string{encryption, good}, nil},
		"unknown key type beside a good":  {[]string{`{"kty":"future","kid":"f"}`, good}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			g := validJWTBearerGrant()
			g.Issuers[0].JWKS = []byte(`{"keys":[` + strings.Join(tc.keys, ",") + `]}`)
			_, err := op.New(append(validBaseOpts(t), op.WithJWTBearerGrant(g))...)
			if len(tc.want) == 0 {
				if err != nil {
					t.Fatalf("op.New: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("op.New accepted the key set")
			}
			if !op.IsServerError(err) {
				t.Errorf("err = %v, want a server configuration error", err)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want it to contain %q", err, want)
				}
			}
		})
	}
}
