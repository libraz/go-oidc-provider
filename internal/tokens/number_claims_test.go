package tokens_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/tokens"
)

// TestSign_KeepsExactNumbers pins that a [json.Number] leaves every signer as
// a JSON number with its digits, at the top level and nested. Decoders in
// this library produce the type to keep amounts exact.
func TestSign_KeepsExactNumbers(t *testing.T) {
	t.Parallel()
	_, entry := mustKeySet(t, "kid-1")
	key := tokens.FromInternalEntry(entry)
	const digits = "12345678901234567890.10"
	amount := map[string]any{"amount": json.Number(digits)}

	for name, sign := range map[string]func() (string, error){
		"id_token": func() (string, error) {
			return tokens.SignIDToken(key, tokens.IDTokenClaims{
				Subject: "user-1", Extra: map[string]any{"top": json.Number(digits), "nested": amount},
			})
		},
		"access token": func() (string, error) {
			return tokens.SignAccessToken(key, tokens.AccessTokenClaims{
				Subject: "user-1", Extra: map[string]any{"top": json.Number(digits)},
				AuthorizationDetails: []map[string]any{{"type": "payment", "nested": amount}},
			})
		},
		"typed JWT": func() (string, error) {
			return tokens.SignTypedJWT(key, "oauth-id-jag+jwt", map[string]any{
				"sub": "user-1", "top": json.Number(digits), "nested": amount,
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw, err := sign()
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			payload, err := base64.RawURLEncoding.DecodeString(strings.Split(raw, ".")[1])
			if err != nil {
				t.Fatalf("decode payload: %v", err)
			}
			for _, want := range []string{`"top":` + digits, `"nested":{"amount":` + digits + `}`} {
				if !strings.Contains(string(payload), want) {
					t.Errorf("payload %s lacks %s", payload, want)
				}
			}
		})
	}
}
