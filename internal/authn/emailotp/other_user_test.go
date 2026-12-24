package emailotp_test

import (
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/emailotp"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestUserOfAnotherSubjectIsAFault runs the factor for sub-1 over a user store
// that answers with another user, whose address must not receive the code. The
// fault does not read as "not enrolled", which can skip the factor.
func TestUserOfAnotherSubjectIsAFault(t *testing.T) {
	t.Parallel()

	const address = "somebody.else@example.com"
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	mailer := &recordingMailer{}
	clock := &emailotp.FakeClock{T: now}
	a, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer: mailer,
		Store:  inmem.New(inmem.WithClock(clock)).EmailOTPs(),
		Users: &fakeUsers{users: map[string]*store.User{
			"sub-1": {Subject: "sub-1 ", Claims: map[string]any{"email": address}},
		}},
		Clock:          clock,
		SendLatencyPad: -1,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	if enrolled, err := a.Enrolled(t.Context(), "sub-1"); enrolled || err == nil || errors.Is(err, store.ErrNotFound) {
		t.Errorf("Enrolled = %v, %v; want a store fault", enrolled, err)
	}
	step, err := a.Continue(t.Context(), authn.ContinueInput{
		Subject:    "sub-1",
		AuthTime:   now,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.EmailFieldName: address}},
	})
	if err == nil || errors.Is(err, store.ErrNotFound) || step.Prompt != nil {
		t.Errorf("Continue = %+v, %v; want a store fault", step, err)
	}
	if msg, n := mailer.snapshot(); n != 0 {
		t.Errorf("a code went to %s", msg.To)
	}
}
