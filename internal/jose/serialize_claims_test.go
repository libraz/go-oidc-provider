package jose_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/jose"
)

// TestSerializeClaims pins the payload bytes a claims set is signed as: a
// json.Number stays a JSON number at any depth, and "<", ">" and "&" are
// written as escapes.
func TestSerializeClaims(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: key}, nil)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	for _, tc := range []struct {
		name   string
		claims any
		want   string
	}{
		{"json.Number", map[string]any{"n": json.Number("1699999999")}, `{"n":1699999999}`},
		{"nested json.Number", map[string]any{"a": []any{map[string]any{"n": json.Number("9007199254740993")}}}, `{"a":[{"n":9007199254740993}]}`},
		{"int64", map[string]any{"n": int64(1699999999)}, `{"n":1699999999}`},
		{"float64", map[string]any{"n": 1699999999.5}, `{"n":1699999999.5}`},
		{"integral float64", map[string]any{"n": float64(1699999999)}, `{"n":1699999999}`},
		{"struct", struct {
			Sub string `json:"sub"`
		}{"u"}, `{"sub":"u"}`},
		{"markup", map[string]any{"s": "<a>&"}, `{"s":"\u003ca\u003e\u0026"}`},
	} {
		raw, err := jose.SerializeClaims(signer, tc.claims)
		if err != nil {
			t.Fatalf("%s: SerializeClaims: %v", tc.name, err)
		}
		sig, err := josev4.ParseSignedCompact(raw, []josev4.SignatureAlgorithm{josev4.ES256})
		if err != nil {
			t.Fatalf("%s: ParseSignedCompact: %v", tc.name, err)
		}
		payload, err := sig.Verify(&key.PublicKey)
		if err != nil {
			t.Fatalf("%s: Verify: %v", tc.name, err)
		}
		if string(payload) != tc.want {
			t.Errorf("%s: payload = %s, want %s", tc.name, payload, tc.want)
		}
	}
	for name, claims := range map[string]any{
		"nil":         nil,
		"nil map":     map[string]any(nil),
		"array":       []string{"a"},
		"bad number":  map[string]any{"n": json.Number("x")},
		"unsupported": map[string]any{"f": func() {}},
	} {
		if raw, err := jose.SerializeClaims(signer, claims); err == nil {
			t.Errorf("%s: signed %q, want an error", name, raw)
		}
	}
}
