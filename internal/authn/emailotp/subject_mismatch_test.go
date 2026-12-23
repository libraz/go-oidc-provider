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

// copiedRowStore answers every Get with owner's record, as a store whose
// row was copied under another subject's key does.
type copiedRowStore struct {
	store.EmailOTPStore
	owner string
}

func (s *copiedRowStore) Get(ctx context.Context, _ string) (*store.EmailOTPRecord, error) {
	return s.EmailOTPStore.Get(ctx, s.owner)
}

// TestContinue_RecordOfAnotherSubjectFailsClosed pins that the code mailed
// to the record's own Subject does not authenticate the subject the record
// was requested for, and that no send builds on such a record.
func TestContinue_RecordOfAnotherSubjectFailsClosed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	const owner, requested = "sub-1", "sub-2"
	ownerAuth, ownerMailer, records := newFixture(t, now)
	code := driveSendStep(t, ownerAuth, ownerMailer, owner)

	mailer := &recordingMailer{}
	a, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer: mailer,
		Store:  &copiedRowStore{EmailOTPStore: records, owner: owner},
		Users: &fakeUsers{users: map[string]*store.User{
			requested: {Subject: requested, Claims: map[string]any{"email": "bob@example.com"}},
		}},
		Clock:          &emailotp.FakeClock{T: now.Add(time.Minute)},
		SendLatencyPad: -1,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	for _, tc := range []struct {
		name    string
		scratch []byte
		values  map[string]string
	}{
		{"verify", emailotp.ScratchVerify, map[string]string{emailotp.CodeFieldName: code}},
		{"send", nil, map[string]string{emailotp.EmailFieldName: "bob@example.com"}},
	} {
		step, err := a.Continue(ctx, authn.ContinueInput{
			Subject:    requested,
			AuthTime:   now,
			Scratch:    tc.scratch,
			Submission: interaction.FormSubmission{Values: tc.values},
		})
		if err == nil || step.Result != nil || step.Prompt != nil {
			t.Errorf("%s: Continue = %+v, %v; want an error and an empty step", tc.name, step, err)
		}
		if errors.Is(err, authn.ErrFactorRetry) || errors.Is(err, authn.ErrFactorAbort) {
			t.Errorf("%s: err = %v, want a store fault rather than a factor verdict", tc.name, err)
		}
	}
	if _, n := mailer.snapshot(); n != 0 {
		t.Errorf("mailer called %d times, want 0", n)
	}
	rec, err := records.Get(ctx, owner)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !rec.ConsumedAt.IsZero() || rec.SendCount != 1 {
		t.Errorf("owner's record = %+v, want it untouched", rec)
	}
}
