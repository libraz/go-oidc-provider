//nolint:testpackage // exercises the unexported ID-token lookup boundary
package tokenexchange

import (
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestLookupIDToken_TimeClaims pins the id_token path to the nbf rule and the
// NumericDate grammar the access-token verifier applies.
func TestLookupIDToken_TimeClaims(t *testing.T) {
	t.Parallel()

	entry, err := keys.GenerateES256("tx-id-token-time-kid")
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	keySet, err := keys.NewSet([]keys.Entry{entry})
	if err != nil {
		t.Fatalf("keys.NewSet: %v", err)
	}
	signer, err := josev4.NewSigner(
		josev4.SigningKey{Algorithm: josev4.ES256, Key: entry.Signer},
		(&josev4.SignerOptions{}).WithHeader("kid", entry.KeyID).WithType("JWT"),
	)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	unix := now.Unix()
	h := &Handler{
		issuer: "https://op.example",
		keys:   keySet,
		clock:  fixedClock{now: now},
		leeway: 30 * time.Second,
		grants: staticGrantStore{grant: &store.Grant{
			ID: "grant-time", Subject: "user-123", ClientID: "caller-client", Scope: []string{"openid"},
		}},
	}
	tests := []struct {
		name       string
		claims     map[string]any
		wantReason string
	}{
		{"nbf within leeway", map[string]any{"nbf": unix + 30}, ""},
		{"nbf beyond leeway", map[string]any{"nbf": unix + 31}, "missing_claim"},
		{"nbf not a number", map[string]any{"nbf": "soon"}, "missing_claim"},
		{"fractional exp", map[string]any{"exp": float64(unix) + 60.5}, ""},
		{"fractional iat", map[string]any{"iat": float64(unix) - 60.5}, ""},
		{"fractional auth_time", map[string]any{"auth_time": float64(unix) - 60.5}, ""},
		{"exp out of range", map[string]any{"exp": 1e300}, "missing_claim"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			claims := map[string]any{
				"iss": "https://op.example", "sub": "user-123", "aud": "caller-client",
				"iat": unix - 60, "exp": unix + 60,
			}
			for k, v := range tc.claims {
				claims[k] = v
			}
			raw, err := jwt.Signed(signer).Claims(claims).Serialize()
			if err != nil {
				t.Fatalf("Serialize: %v", err)
			}
			result, lookupErr := h.lookupIDToken(t.Context(), raw)
			if (lookupErr != nil) != (tc.wantReason != "") || result.reason != tc.wantReason {
				t.Fatalf("reason=%q err=%v, want reason %q", result.reason, lookupErr, tc.wantReason)
			}
		})
	}
}
