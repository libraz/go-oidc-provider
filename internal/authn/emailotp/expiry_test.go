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
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestContinue_RecordWithoutExpiryIsExpired writes a challenge with no
// ExpiresAt straight to the store, as a lossy backend would return it, and
// submits its correct code.
func TestContinue_RecordWithoutExpiryIsExpired(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	clock := &emailotp.FakeClock{T: now}
	st := inmem.New(inmem.WithClock(clock))
	auth, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer: &recordingMailer{},
		Store:  st.EmailOTPs(),
		Users:  &fakeUsers{users: map[string]*store.User{"sub": {Subject: "sub"}}},
		Clock:  clock,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	rec := newRecord(t, "sub", "123456", now.Add(-time.Minute), time.Time{})
	rec.RetainUntil = now.Add(24 * time.Hour)
	if err := st.EmailOTPs().Put(ctx, rec); err != nil {
		t.Fatalf("Put: %v", err)
	}

	_, err = auth.Continue(ctx, authn.ContinueInput{
		Subject:    "sub",
		Scratch:    []byte("verify"),
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: "123456"}},
	})
	if !errors.Is(err, emailotp.ErrExpired) {
		t.Errorf("Continue err = %v, want ErrExpired", err)
	}
}
