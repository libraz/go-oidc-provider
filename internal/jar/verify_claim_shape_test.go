package jar_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/jar"
)

// TestVerify_RejectsMistypedClaims pins that a claim present with an unusable
// type is refused. Reading it as absent would skip the check it carries.
func TestVerify_RejectsMistypedClaims(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		claim string
		value any
		want  error
	}{
		{"string nbf", "nbf", "4102444800", jar.ErrParse},
		{"string iat", "iat", "4102444800", jar.ErrParse},
		{"null iat", "iat", nil, jar.ErrParse},
		{"iat past year 9999", "iat", json.Number("1e300"), jar.ErrParse},
		{"negative nbf", "nbf", json.Number("-1e300"), jar.ErrParse},
		{"numeric jti", "jti", 12345, jar.ErrParse},
		{"numeric client_id", "client_id", 12345, jar.ErrParse},
		{"other client_id", "client_id", "client-2", jar.ErrClientIDMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			claims := happyClaims(now)
			claims[tc.claim] = tc.value
			raw, keys := makeRequestObject(t, claims)
			_, err := newTestVerifier(t, now, keys).Verify(context.Background(), raw, testClientID, newClient())
			if !errors.Is(err, tc.want) {
				t.Fatalf("err=%v want %v", err, tc.want)
			}
		})
	}
}

// TestVerify_AcceptsFractionalTimeClaims is the control for the shape check:
// RFC 7519 §2 allows a NumericDate to carry a fraction.
func TestVerify_AcceptsFractionalTimeClaims(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	claims := happyClaims(now)
	claims["iat"] = float64(now.Unix()) - 0.5
	claims["nbf"] = float64(now.Unix()) - 0.5
	raw, keys := makeRequestObject(t, claims)
	if _, err := newTestVerifier(t, now, keys).Verify(context.Background(), raw, testClientID, newClient()); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}
