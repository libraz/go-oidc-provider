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

// TestContinueVerify_RedeemedCodeIsRecordedAsRejected pins that a redeemed
// code, replayed or lost to a concurrent redemption, still answers as
// expired while carrying the marker that files it on the audit feed. A
// code that merely timed out carries none.
func TestContinueVerify_RedeemedCodeIsRecordedAsRejected(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name         string
		arrange      func(t *testing.T, st *consumeBlockedStore, clock *emailotp.FakeClock)
		wantRejected bool
	}{
		{
			name: "replayed",
			arrange: func(t *testing.T, st *consumeBlockedStore, _ *emailotp.FakeClock) {
				t.Helper()
				rec, err := st.Get(context.Background(), "sub-1")
				if err != nil {
					t.Fatalf("Get: %v", err)
				}
				rec.ConsumedAt = now
				if err := st.inner.Consume(context.Background(), rec); err != nil {
					t.Fatalf("Consume: %v", err)
				}
			},
			wantRejected: true,
		},
		{
			name: "lost to a concurrent redemption",
			arrange: func(_ *testing.T, st *consumeBlockedStore, _ *emailotp.FakeClock) {
				st.blockConsume = true
			},
			wantRejected: true,
		},
		{
			name: "timed out",
			arrange: func(_ *testing.T, _ *consumeBlockedStore, clock *emailotp.FakeClock) {
				clock.T = now.Add(emailotp.DefaultCodeTTL + time.Second)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			clock := &emailotp.FakeClock{T: now}
			st := &consumeBlockedStore{inner: inmem.New(inmem.WithClock(clock)).EmailOTPs()}
			mailer := &recordingMailer{}
			a, err := emailotp.NewAuthenticator(emailotp.Config{
				Mailer: mailer,
				Store:  st,
				Users: &fakeUsers{users: map[string]*store.User{
					"sub-1": {Subject: "sub-1", Claims: map[string]any{"email": "alice@example.com"}},
				}},
				Clock:          clock,
				SendLatencyPad: -1,
			})
			if err != nil {
				t.Fatalf("NewAuthenticator: %v", err)
			}
			code := driveSendStep(t, a, mailer, "sub-1")
			tc.arrange(t, st, clock)

			step, err := a.Continue(context.Background(), authn.ContinueInput{
				Subject:    "sub-1",
				AuthTime:   now,
				Scratch:    emailotp.ScratchVerify,
				Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: code}},
			})
			if step.Result != nil {
				t.Errorf("Result = %+v, want none", step.Result)
			}
			if !errors.Is(err, emailotp.ErrExpired) || !errors.Is(err, authn.ErrFactorAbort) {
				t.Fatalf("err = %v, want ErrExpired as a factor abort", err)
			}
			if got := errors.Is(err, authn.ErrCredentialRejected); got != tc.wantRejected {
				t.Errorf("errors.Is(err, ErrCredentialRejected) = %v, want %v", got, tc.wantRejected)
			}
		})
	}
}
