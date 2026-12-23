package dpop_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/dpop"
)

// TestVerify_ComparesTypAsAMediaType pins RFC 7515 §4.1.9 on the proof's typ:
// spelling is free in case and the application/ prefix, the type itself is not.
func TestVerify_ComparesTypAsAMediaType(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	key := newES256Key(t)
	for typ, want := range map[string]error{
		"dpop+jwt":               nil,
		"DPoP+JWT":               nil,
		"application/dpop+jwt":   nil,
		"at+jwt":                 dpop.ErrProofMalformed,
		"dpop+jwt+suffix":        dpop.ErrProofMalformed,
		"text/dpop+jwt":          dpop.ErrProofMalformed,
		"application/logout+jwt": dpop.ErrProofMalformed,
		"oauth-authz-req+jwt":    dpop.ErrProofMalformed,
	} {
		t.Run(typ, func(t *testing.T) {
			t.Parallel()
			_, err := newVerifier(t, now).Verify(context.Background(), dpop.VerifyInput{
				ProofHeader: signProof(t, key, goodClaims(now), typ),
				Method:      "POST",
				URL:         mustParseURL(t, "https://op.example/oidc/token"),
				TLS:         true,
			})
			if !errors.Is(err, want) {
				t.Fatalf("err=%v want %v", err, want)
			}
		})
	}
}
