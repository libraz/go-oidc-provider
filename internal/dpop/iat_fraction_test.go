package dpop_test

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/dpop"
)

// TestVerify_IATNumericDate pins the RFC 7519 §2 NumericDate shapes of the
// proof's iat: a fraction is legal, a string is not.
func TestVerify_IATNumericDate(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	key := newES256Key(t)
	for name, tc := range map[string]struct {
		iat any
		ok  bool
	}{
		"integer":  {now.Unix(), true},
		"fraction": {float64(now.Unix()) - 0.25, true},
		"string":   {"1777204800", false},
		"overflow": {1e300, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claims := goodClaims(now)
			claims["iat"] = tc.iat
			_, err := newVerifier(t, now).Check(context.Background(), dpop.VerifyInput{
				ProofHeader: signProof(t, key, claims, ""),
				Method:      "POST",
				URL:         mustParseURL(t, "https://op.example/oidc/token"),
			})
			if (err == nil) != tc.ok {
				t.Errorf("iat=%v: err=%v, want accepted=%v", tc.iat, err, tc.ok)
			}
		})
	}
}
