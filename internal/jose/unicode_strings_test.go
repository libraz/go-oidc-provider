package jose_test

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// The decoder reads each of these as U+FFFD, so values the sender tells apart
// would compare equal.
var notUnicode = []string{`a\ud800`, `a\udc00\ud800`, "a\xff"}

func TestDecodeClaims_RefusesNonUnicodeStrings(t *testing.T) {
	t.Parallel()

	for _, s := range notUnicode {
		for _, payload := range []string{`{"sub":"` + s + `"}`, `{"` + s + `":1}`, `{"act":{"sub":["` + s + `"]}}`} {
			if _, err := jose.DecodeClaims([]byte(payload)); !errors.Is(err, jose.ErrClaimsMalformed) {
				t.Errorf("DecodeClaims(%q): %v, want ErrClaimsMalformed", payload, err)
			}
		}
	}
	claims, err := jose.DecodeClaims([]byte(`{"sub":"\ud83d\ude00\\ud800"}`))
	if err != nil {
		t.Fatal(err)
	}
	if sub, _, err := claims.String("sub"); err != nil || sub != "\U0001F600\\ud800" {
		t.Errorf("sub = %q, %v", sub, err)
	}
}

func TestParseSigned_RefusesNonUnicodeHeader(t *testing.T) {
	t.Parallel()

	compact := func(header string) string {
		part := base64.RawURLEncoding.EncodeToString([]byte(header))
		return part + ".e30.c2ln"
	}
	if _, _, err := jose.ParseSigned(compact(`{"alg":"ES256","kid":"\ud83d\ude00"}`)); err != nil {
		t.Fatalf("valid header: %v", err)
	}
	for _, s := range notUnicode {
		if _, _, err := jose.ParseSigned(compact(`{"alg":"ES256","kid":"` + s + `"}`)); !errors.Is(err, jose.ErrMalformed) {
			t.Errorf("kid %q: %v, want ErrMalformed", s, err)
		}
	}
}

// A set with such a string is malformed as a whole; only a key that cannot be
// used is skipped.
func TestDecodeJWKSet_RefusesNonUnicodeStrings(t *testing.T) {
	t.Parallel()

	const key = `{"kty":"EC","crv":"P-256","kid":"k",` +
		`"x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}`
	if _, n, err := jose.DecodeJWKSet([]byte(`{"keys":[` + key + `]}`)); err != nil || n != 1 {
		t.Fatalf("valid set: %d keys, %v", n, err)
	}
	for _, s := range notUnicode {
		body := `{"keys":[` + key + `,{"kty":"oct","kid":"` + s + `"}]}`
		if _, _, err := jose.DecodeJWKSet([]byte(body)); err == nil {
			t.Errorf("a set with kid %q was accepted", s)
		}
	}
}
