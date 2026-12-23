package tokens_test

import (
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/tokens"
)

// TestVerify_TimeClaims pins one leeway and one RFC 7519 NumericDate grammar
// across exp, nbf and iat. Another producer holding the OP key (a custom grant)
// may emit nbf and fractional dates the built-in signer never does.
func TestVerify_TimeClaims(t *testing.T) {
	t.Parallel()

	set, entry := mustKeySet(t, "kid-1")
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	const leeway = 30 * time.Second
	unix := now.Unix()

	cases := []struct {
		name    string
		claims  map[string]any
		wantErr error
	}{
		{"nbf in the past", map[string]any{"nbf": unix - 60}, nil},
		{"nbf within leeway", map[string]any{"nbf": unix + 30}, nil},
		{"nbf beyond leeway", map[string]any{"nbf": unix + 31}, tokens.ErrAccessTokenMalformed},
		{"nbf fractionally beyond leeway", map[string]any{"nbf": float64(unix) + 30.5}, tokens.ErrAccessTokenMalformed},
		{"nbf null", map[string]any{"nbf": nil}, nil},
		{"nbf not a number", map[string]any{"nbf": "soon"}, tokens.ErrAccessTokenMalformed},
		{"fractional exp", map[string]any{"exp": float64(unix) + 60.5}, nil},
		{"fractional iat", map[string]any{"iat": float64(unix) - 60.5}, nil},
		{"fractional auth_time", map[string]any{"auth_time": float64(unix) - 60.5}, nil},
		{"iat at the leeway", map[string]any{"iat": unix + 30}, nil},
		{"iat beyond leeway", map[string]any{"iat": unix + 31}, tokens.ErrAccessTokenMalformed},
		{"exp just inside the leeway", map[string]any{"exp": unix - 29}, nil},
		{"exp exactly at the leeway", map[string]any{"exp": unix - 30}, tokens.ErrAccessTokenExpired},
		{"exp out of range", map[string]any{"exp": 1e300}, tokens.ErrAccessTokenMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			claims := map[string]any{
				"iss": "https://op.example.com", "sub": "user-1", "aud": "client-1",
				"client_id": "client-1", "jti": "time-claims",
				"iat": unix - 60, "exp": unix + 60,
			}
			for k, v := range tc.claims {
				claims[k] = v
			}
			v := &tokens.AccessTokenVerifier{
				Keys: set, Issuer: "https://op.example.com", Clock: fakeClock{now: now}, Leeway: leeway,
			}
			_, _, err := v.Verify(t.Context(), signedRawAccessToken(t, entry, claims))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err=%v want %v", err, tc.wantErr)
			}
		})
	}
}
