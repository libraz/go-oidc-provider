package emailotp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/emailotp"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestContinueSend_LockedRecordIsRefused pins that no code is reserved or
// mailed while the record's own lock is in force: every submission of it
// would be refused.
func TestContinueSend_LockedRecordIsRefused(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, mailer, records := newFixture(t, now)
	if err := records.Put(ctx, &store.EmailOTPRecord{
		Subject:           "sub-1",
		CodeSalt:          []byte("old-salt"),
		CodeHash:          []byte("old-hash"),
		ExpiresAt:         now.Add(time.Minute),
		RetainUntil:       now.Add(24 * time.Hour),
		FailedCount:       emailotp.LockThresholdShort,
		FirstFailureAt:    now.Add(-10 * time.Minute),
		LockedUntil:       now.Add(50 * time.Minute),
		LastSendAttemptAt: now.Add(-10 * time.Minute),
		SendWindowStart:   now.Add(-10 * time.Minute),
		SendCount:         1,
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	before, err := records.Get(ctx, "sub-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	step, err := a.Continue(ctx, authn.ContinueInput{
		Subject:    "sub-1",
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.EmailFieldName: "alice@example.com"}},
	})
	if !errors.Is(err, emailotp.ErrLocked) {
		t.Fatalf("Continue (send) err = %v, want ErrLocked", err)
	}
	if step.Prompt != nil {
		t.Errorf("prompt = %+v, want none", step.Prompt)
	}
	if _, n := mailer.snapshot(); n != 0 {
		t.Errorf("mailer called %d times under a lock, want 0", n)
	}
	after, err := records.Get(ctx, "sub-1")
	if err != nil {
		t.Fatalf("Get after the refusal: %v", err)
	}
	if after.Version != before.Version {
		t.Errorf("record was rewritten: Version %d -> %d", before.Version, after.Version)
	}
}
