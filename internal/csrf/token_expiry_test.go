package csrf_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/csrf"
)

// TestSigner_Verify_ExpiresAtMaxAge pins that a token is dead at the instant
// its lifetime ends, as every stored record is at its expiry.
func TestSigner_Verify_ExpiresAtMaxAge(t *testing.T) {
	t.Parallel()

	signer, err := csrf.NewSigner(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	issued := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	token, err := signer.Issue("session", issued)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	const maxAge = time.Minute
	if err := signer.Verify(token, "session", issued.Add(maxAge-time.Nanosecond), maxAge); err != nil {
		t.Errorf("just before the end: %v", err)
	}
	if err := signer.Verify(token, "session", issued.Add(maxAge), maxAge); !errors.Is(err, csrf.ErrTokenInvalid) {
		t.Errorf("at the end: err=%v want ErrTokenInvalid", err)
	}
}
