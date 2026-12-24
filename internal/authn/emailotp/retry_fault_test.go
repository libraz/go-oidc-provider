package emailotp_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/emailotp"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// swappedUsers answers from users until err is set, then with err after
// calling leave.
type swappedUsers struct {
	*fakeUsers
	err   error
	leave func()
}

func (s *swappedUsers) FindBySubject(ctx context.Context, sub string) (*store.User, error) {
	if s.err != nil {
		s.leave()
		return nil, s.err
	}
	return s.fakeUsers.FindBySubject(ctx, sub)
}

// TestWrongCode_LogsAUserStoreFault enters a wrong code while the user store
// fails. The factor starts over as for a deleted user, so the log is the only
// sign of the fault.
func TestWrongCode_LogsAUserStoreFault(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err   error
		left  bool // the caller gave up on the request
		lines int
	}{
		"store fault":  {err: errors.New("connection refused"), lines: 1},
		"user deleted": {err: store.ErrNotFound},
		"caller left":  {err: context.Canceled, left: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clock := &emailotp.FakeClock{T: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}
			users := &swappedUsers{fakeUsers: &fakeUsers{users: map[string]*store.User{
				"sub-1": {Subject: "sub-1", Claims: map[string]any{"email": "alice@example.com"}},
			}}}
			mailer := &recordingMailer{}
			var log bytes.Buffer
			a, err := emailotp.NewAuthenticator(emailotp.Config{
				Mailer:         mailer,
				Store:          inmem.New(inmem.WithClock(clock)).EmailOTPs(),
				Users:          users,
				Clock:          clock,
				SendLatencyPad: -1,
				Logger:         slog.New(slog.NewTextHandler(&log, nil)),
			})
			if err != nil {
				t.Fatalf("NewAuthenticator: %v", err)
			}
			code := driveSendStep(t, a, mailer, "sub-1")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			users.err, users.leave = tc.err, func() {}
			if tc.left {
				users.leave = cancel
			}

			step, err := a.Continue(ctx, authn.ContinueInput{
				Subject:    "sub-1",
				Scratch:    emailotp.ScratchVerify,
				Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: "wrong"}},
			})
			if !errors.Is(err, emailotp.ErrRetry) || step.Prompt != nil || step.Scratch != nil || step.Result != nil {
				t.Errorf("Continue = %+v, %v; want an empty step with ErrRetry", step, err)
			}
			out := log.String()
			if got := strings.Count(out, "\n"); got != tc.lines {
				t.Errorf("%d log lines, want %d: %s", got, tc.lines, out)
			}
			if tc.lines > 0 && (!strings.Contains(out, "level=ERROR") || !strings.Contains(out, "subject=sub-1") || !strings.Contains(out, "connection refused")) {
				t.Errorf("log = %q, want an ERROR line with the subject and the cause", out)
			}
			if strings.Contains(out, code) || strings.Contains(out, "alice@example.com") {
				t.Errorf("log = %q, want neither the code nor the address", out)
			}
		})
	}
}
