package introspectendpoint

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// TestSignIntrospectionJWT_KeepsNumbers: an amount read from a store as a
// [json.Number] stays a number inside the signed response.
func TestSignIntrospectionJWT_KeepsNumbers(t *testing.T) {
	t.Parallel()
	_, key := newJTIProbeKeys(t)
	raw, err := signIntrospectionJWT(Deps{Issuer: "https://op.example", SigningKey: key}, "rs", response{
		Active:               true,
		AuthorizationDetails: []map[string]any{{"type": "payment", "amount": json.Number("12.50")}},
	})
	if err != nil {
		t.Fatalf("signIntrospectionJWT: %v", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(raw, ".")[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if !strings.Contains(string(payload), `"amount":12.50`) {
		t.Errorf("payload = %s, want the amount as the number 12.50", payload)
	}
}
