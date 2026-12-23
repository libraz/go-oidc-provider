package emailotp_test

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/emailotp"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

type recordingMailer struct {
	mu   sync.Mutex
	last *emailotp.Message
	n    int
	err  error
}

func (m *recordingMailer) Send(_ context.Context, msg emailotp.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	cp := msg
	m.last = &cp
	m.n++
	return nil
}

func (m *recordingMailer) snapshot() (*emailotp.Message, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last, m.n
}

type fakeUsers struct {
	users map[string]*store.User
}

func (u *fakeUsers) FindBySubject(_ context.Context, sub string) (*store.User, error) {
	if u, ok := u.users[sub]; ok {
		return u, nil
	}
	return nil, store.ErrNotFound
}

func newFixture(t *testing.T, now time.Time) (*emailotp.Authenticator, *recordingMailer, store.EmailOTPStore) {
	t.Helper()
	clock := &emailotp.FakeClock{T: now}
	st := inmem.New(inmem.WithClock(clock))
	users := &fakeUsers{
		users: map[string]*store.User{
			"sub-1": {Subject: "sub-1", Claims: map[string]any{"email": "alice@example.com"}},
		},
	}
	mailer := &recordingMailer{}
	a, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer: mailer,
		Store:  st.EmailOTPs(),
		Users:  users,
		Clock:  clock,
		// Disable the latency pad: the FakeClock never moves
		// during a real-time time.Sleep, so a non-zero pad would
		// inflate every test run by the configured duration.
		SendLatencyPad: -1,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	return a, mailer, st.EmailOTPs()
}

func TestNewAuthenticatorRequiresDeps(t *testing.T) {
	t.Parallel()
	users := &fakeUsers{}
	st := inmem.New().EmailOTPs()
	mailer := emailotp.MailerFunc(func(_ context.Context, _ emailotp.Message) error { return nil })

	if _, err := emailotp.NewAuthenticator(emailotp.Config{Store: st, Users: users}); !errors.Is(err, emailotp.ErrMailerRequired) {
		t.Errorf("missing Mailer: err = %v, want ErrMailerRequired", err)
	}
	if _, err := emailotp.NewAuthenticator(emailotp.Config{Mailer: mailer, Users: users}); !errors.Is(err, emailotp.ErrStoreRequired) {
		t.Errorf("missing Store: err = %v, want ErrStoreRequired", err)
	}
	if _, err := emailotp.NewAuthenticator(emailotp.Config{Mailer: mailer, Store: st}); !errors.Is(err, emailotp.ErrUsersRequired) {
		t.Errorf("missing Users: err = %v, want ErrUsersRequired", err)
	}
}

func TestAuthenticatorTypeAALAMRPrompts(t *testing.T) {
	t.Parallel()
	a, _, _ := newFixture(t, time.Now())
	if a.Type() != authn.FactorEmailOTP {
		t.Errorf("Type = %v, want FactorEmailOTP", a.Type())
	}
	if a.AAL() != authn.AAL2 {
		t.Errorf("AAL = %v, want AAL2", a.AAL())
	}
	if a.AMR() != "otp" {
		t.Errorf("AMR = %q, want \"otp\"", a.AMR())
	}
	got := a.Prompts()
	if len(got) != 2 || got[0] != emailotp.PromptTypeSend || got[1] != emailotp.PromptTypeVerify {
		t.Errorf("Prompts = %v, want [send, verify]", got)
	}
}

func TestBeginRequiresSubjectAndEmitsSendPrompt(t *testing.T) {
	t.Parallel()
	a, _, _ := newFixture(t, time.Now())

	if _, err := a.Begin(context.Background(), authn.BeginInput{}); !errors.Is(err, emailotp.ErrSubjectRequired) {
		t.Errorf("Begin without Subject: err = %v, want ErrSubjectRequired", err)
	}
	step, err := a.Begin(context.Background(), authn.BeginInput{Subject: "sub-1"})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if step.Prompt == nil || step.Prompt.Type != emailotp.PromptTypeSend {
		t.Fatalf("Begin step = %+v, want send prompt", step)
	}
	if _, ok := step.Prompt.Data.(interaction.EmailOTPSendPromptData); !ok {
		t.Errorf("Begin Data = %T, want EmailOTPSendPromptData", step.Prompt.Data)
	}
	if len(step.Prompt.Inputs) != 1 || step.Prompt.Inputs[0].Name != emailotp.EmailFieldName {
		t.Errorf("Begin Inputs = %+v, want single email field", step.Prompt.Inputs)
	}
}

func TestContinueCrossFactorLockoutSurfacesAsErrLocked(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	clock := &emailotp.FakeClock{T: now}
	st := inmem.New(inmem.WithClock(clock))
	users := &fakeUsers{users: map[string]*store.User{
		"sub-1": {Subject: "sub-1", Claims: map[string]any{"email": "alice@example.com"}},
	}}
	mailer := &recordingMailer{}
	a, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer:         mailer,
		Store:          st.EmailOTPs(),
		Users:          users,
		Clock:          clock,
		SendLatencyPad: -1,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	counter, err := lockout.New(st.AuthnLockouts(), nil)
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	for i := 1; i <= 30; i++ {
		if _, err := recordFailure(context.Background(), counter, "sub-1"); err != nil {
			t.Fatalf("RecordFailure %d: %v", i, err)
		}
	}
	a = a.WithLockout(counter)

	_, err = a.Continue(context.Background(), authn.ContinueInput{
		Subject: "sub-1",
		Submission: interaction.FormSubmission{Values: map[string]string{
			emailotp.EmailFieldName: "alice@example.com",
		}},
	})
	if !errors.Is(err, emailotp.ErrLocked) {
		t.Fatalf("send err=%v want ErrLocked", err)
	}
	if _, n := mailer.snapshot(); n != 0 {
		t.Fatalf("mailer called %d times while locked", n)
	}

	_, err = a.Continue(context.Background(), authn.ContinueInput{
		Subject: "sub-1",
		Scratch: emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{
			emailotp.CodeFieldName: "000000",
		}},
	})
	if !errors.Is(err, emailotp.ErrLocked) {
		t.Fatalf("verify err=%v want ErrLocked", err)
	}
}

func TestContinueSendMatchedEmailDeliversAndPersists(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, mailer, recStore := newFixture(t, now)

	step, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject: "sub-1",
		Submission: interaction.FormSubmission{
			Values: map[string]string{emailotp.EmailFieldName: "Alice@Example.com"},
		},
	})
	if err != nil {
		t.Fatalf("Continue: %v", err)
	}
	if step.Prompt == nil || step.Prompt.Type != emailotp.PromptTypeVerify {
		t.Fatalf("Continue step = %+v, want verify prompt", step)
	}
	data, ok := step.Prompt.Data.(interaction.EmailOTPVerifyPromptData)
	if !ok {
		t.Fatalf("verify Data = %T, want EmailOTPVerifyPromptData", step.Prompt.Data)
	}
	if data.MaskedEmail != "a***@e***" {
		t.Errorf("MaskedEmail = %q, want \"a***@e***\"", data.MaskedEmail)
	}
	if !data.ExpiresAt.Equal(now.Add(emailotp.DefaultCodeTTL)) {
		t.Errorf("ExpiresAt = %v, want %v", data.ExpiresAt, now.Add(emailotp.DefaultCodeTTL))
	}
	if len(step.Scratch) == 0 {
		t.Errorf("Scratch must be set on verify step")
	}
	msg, n := mailer.snapshot()
	if n != 1 {
		t.Fatalf("Mailer.Send called %d times, want 1", n)
	}
	if msg.To != "alice@example.com" {
		t.Errorf("Mailer.To = %q, want bound email", msg.To)
	}
	if len(msg.Code) != emailotp.CodeDigits {
		t.Errorf("Mailer.Code length = %d, want %d", len(msg.Code), emailotp.CodeDigits)
	}
	rec, err := recStore.Get(context.Background(), "sub-1")
	if err != nil {
		t.Fatalf("Get persisted record: %v", err)
	}
	if rec.SentAt.IsZero() {
		t.Errorf("SentAt zero on matched email")
	}
}

func TestContinueSendCarriesVerifyLockoutCounters(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, _, recStore := newFixture(t, now)
	firstFailure := now.Add(-time.Hour)
	// The lock has run out: a send under a lock in force is refused.
	lockedUntil := now.Add(-time.Minute)
	if err := recStore.Put(context.Background(), &store.EmailOTPRecord{
		Subject:           "sub-1",
		CodeSalt:          []byte("old-salt"),
		CodeHash:          []byte("old-hash"),
		ExpiresAt:         now.Add(time.Minute),
		FailedCount:       emailotp.LockThresholdShort,
		FirstFailureAt:    firstFailure,
		LockedUntil:       lockedUntil,
		LastSendAttemptAt: now.Add(-time.Minute),
		SendWindowStart:   now.Add(-time.Hour),
		SendCount:         1,
	}); err != nil {
		t.Fatalf("Put prior record: %v", err)
	}
	prior, err := recStore.Get(context.Background(), "sub-1")
	if err != nil {
		t.Fatalf("Get prior record: %v", err)
	}

	if _, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject: "sub-1",
		Submission: interaction.FormSubmission{
			Values: map[string]string{emailotp.EmailFieldName: "Alice@Example.com"},
		},
	}); err != nil {
		t.Fatalf("Continue resend: %v", err)
	}
	rec, err := recStore.Get(context.Background(), "sub-1")
	if err != nil {
		t.Fatalf("Get resent record: %v", err)
	}
	if rec.FailedCount != emailotp.LockThresholdShort {
		t.Fatalf("FailedCount=%d want %d", rec.FailedCount, emailotp.LockThresholdShort)
	}
	if !rec.FirstFailureAt.Equal(firstFailure) {
		t.Fatalf("FirstFailureAt=%v want %v", rec.FirstFailureAt, firstFailure)
	}
	if !rec.LockedUntil.Equal(lockedUntil) {
		t.Fatalf("LockedUntil=%v want %v", rec.LockedUntil, lockedUntil)
	}
	if rec.Version == 0 || rec.Version >= math.MaxInt64 || rec.Version == prior.Version {
		t.Fatalf("Version=%d want a fresh usable token after the resend CAS (prior=%d)", rec.Version, prior.Version)
	}
}

func TestContinueSendMismatchedEmailSkipsMailer(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, mailer, recStore := newFixture(t, now)

	step, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject: "sub-1",
		Submission: interaction.FormSubmission{
			Values: map[string]string{emailotp.EmailFieldName: "intruder@example.com"},
		},
	})
	if err != nil {
		t.Fatalf("Continue: %v", err)
	}
	if step.Prompt == nil || step.Prompt.Type != emailotp.PromptTypeVerify {
		t.Fatalf("Continue step = %+v, want verify prompt regardless of email", step)
	}
	data := step.Prompt.Data.(interaction.EmailOTPVerifyPromptData)
	if data.MaskedEmail != "a***@e***" {
		t.Errorf("MaskedEmail must reflect bound email, got %q", data.MaskedEmail)
	}
	if _, n := mailer.snapshot(); n != 0 {
		t.Errorf("Mailer.Send called %d times on mismatch, want 0", n)
	}
	rec, err := recStore.Get(context.Background(), "sub-1")
	if err != nil {
		t.Fatalf("Get persisted record: %v", err)
	}
	if !rec.SentAt.IsZero() {
		t.Errorf("SentAt non-zero on mismatched email: %v", rec.SentAt)
	}
}

func TestContinueSendMissingEmail(t *testing.T) {
	t.Parallel()
	a, _, _ := newFixture(t, time.Now())
	_, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		Submission: interaction.FormSubmission{Values: map[string]string{}},
	})
	if !errors.Is(err, emailotp.ErrEmailMissing) {
		t.Errorf("err = %v, want ErrEmailMissing", err)
	}
}

func TestContinueSendNoBoundEmailClaim(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	clock := &emailotp.FakeClock{T: now}
	st := inmem.New(inmem.WithClock(clock))
	users := &fakeUsers{users: map[string]*store.User{
		"sub-1": {Subject: "sub-1", Claims: map[string]any{}},
	}}
	mailer := &recordingMailer{}
	a, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer: mailer, Store: st.EmailOTPs(), Users: users, Clock: clock, SendLatencyPad: -1,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	_, err = a.Continue(context.Background(), authn.ContinueInput{
		Subject: "sub-1",
		Submission: interaction.FormSubmission{Values: map[string]string{
			emailotp.EmailFieldName: "alice@example.com",
		}},
	})
	if !errors.Is(err, emailotp.ErrEmailNotBound) {
		t.Errorf("err = %v, want ErrEmailNotBound", err)
	}
}

// driveSendStep runs the send step against the matched email and
// returns the issued code by capturing the mailer's last delivery.
func driveSendStep(t *testing.T, a *emailotp.Authenticator, mailer *recordingMailer, subject string) string {
	t.Helper()
	step, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject: subject,
		Submission: interaction.FormSubmission{Values: map[string]string{
			emailotp.EmailFieldName: "alice@example.com",
		}},
	})
	if err != nil {
		t.Fatalf("Continue (send): %v", err)
	}
	if len(step.Scratch) == 0 {
		t.Fatal("send step missing Scratch")
	}
	msg, _ := mailer.snapshot()
	if msg == nil {
		t.Fatal("mailer never invoked")
	}
	return msg.Code
}

func TestContinueVerifyCorrectCodeEmitsResult(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, mailer, recStore := newFixture(t, now)

	code := driveSendStep(t, a, mailer, "sub-1")
	authTime := now.Add(time.Second)
	step, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		AuthTime:   authTime,
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: code}},
	})
	if err != nil {
		t.Fatalf("Continue (verify): %v", err)
	}
	if step.Result == nil || step.Result.Subject != "sub-1" {
		t.Fatalf("Result = %+v, want subject sub-1", step.Result)
	}
	if !step.Result.AuthTime.Equal(authTime) {
		t.Errorf("AuthTime = %v, want %v", step.Result.AuthTime, authTime)
	}
	// H-AUTHN-1: success now persists the record with ConsumedAt
	// stamped instead of deleting it. The single-use invariant is
	// enforced by the ConsumedAt guard on the next verify, not by
	// row absence.
	rec, gerr := recStore.Get(context.Background(), "sub-1")
	if gerr != nil {
		t.Fatalf("record dropped after success: err = %v", gerr)
	}
	if rec.ConsumedAt.IsZero() {
		t.Errorf("ConsumedAt not stamped on persisted record")
	}
}

func TestContinueVerifyWrongCodeReturnsRetryAndIncrementsCounter(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, mailer, recStore := newFixture(t, now)
	_ = driveSendStep(t, a, mailer, "sub-1")

	step, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: "000000"}},
	})
	// A wrong code must route through ErrFactorRetry so the orchestrator
	// observes the failure and advances the brute-force counter.
	if !errors.Is(err, emailotp.ErrRetry) {
		t.Fatalf("Continue (verify wrong) err = %v, want emailotp.ErrRetry", err)
	}
	if !errors.Is(err, authn.ErrFactorRetry) {
		t.Fatalf("Continue (verify wrong) err = %v, want to wrap authn.ErrFactorRetry", err)
	}
	// M-3: a wrong code re-shows the verify prompt (delivered code still
	// valid) instead of restarting at the send screen. The step carries
	// the verify scratch so the orchestrator preserves the sub-step.
	if step.Result != nil {
		t.Fatalf("expected no Result on retry, got %+v", step.Result)
	}
	if step.Prompt == nil || step.Prompt.Type != emailotp.PromptTypeVerify {
		t.Fatalf("expected verify prompt on retry, got %+v", step.Prompt)
	}
	if string(step.Scratch) != string(emailotp.ScratchVerify) {
		t.Fatalf("expected verify scratch on retry, got %v", step.Scratch)
	}
	rec, err := recStore.Get(context.Background(), "sub-1")
	if err != nil {
		t.Fatalf("Get record: %v", err)
	}
	if rec.FailedCount != 1 {
		t.Errorf("FailedCount = %d, want 1", rec.FailedCount)
	}
}

// A correct code remains usable after a typo. This crosses the verifier's
// wrong-code CAS (which increments FailedCount) with its later Consume
// transition (which clears it), so it protects the real store sequence rather
// than merely asserting each operation independently.
func TestContinueVerifyCorrectCodeAfterWrongCodeConsumesChallenge(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, mailer, recStore := newFixture(t, now)
	code := driveSendStep(t, a, mailer, "sub-1")

	if _, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: "not-a-code"}},
	}); !errors.Is(err, emailotp.ErrRetry) {
		t.Fatalf("Continue (wrong code) err = %v, want emailotp.ErrRetry", err)
	}

	step, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: code}},
	})
	if err != nil {
		t.Fatalf("Continue (correct code after retry): %v", err)
	}
	if step.Result == nil || step.Result.Subject != "sub-1" {
		t.Fatalf("Result = %+v, want subject sub-1", step.Result)
	}
	rec, err := recStore.Get(context.Background(), "sub-1")
	if err != nil {
		t.Fatalf("Get consumed record: %v", err)
	}
	if rec.FailedCount != 0 || !rec.FirstFailureAt.IsZero() || rec.ConsumedAt.IsZero() {
		t.Fatalf("consumed record = %+v, want cleared failures and ConsumedAt", rec)
	}
}

func TestContinueVerifyExpiredReturnsError(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	clock := &emailotp.FakeClock{T: now}
	st := inmem.New(inmem.WithClock(clock))
	users := &fakeUsers{users: map[string]*store.User{
		"sub-1": {Subject: "sub-1", Claims: map[string]any{"email": "alice@example.com"}},
	}}
	mailer := &recordingMailer{}
	a, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer: mailer, Store: st.EmailOTPs(), Users: users, Clock: clock, SendLatencyPad: -1,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	_ = driveSendStep(t, a, mailer, "sub-1")

	clock.T = now.Add(emailotp.DefaultCodeTTL + time.Second)
	_, err = a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: "000000"}},
	})
	if !errors.Is(err, emailotp.ErrExpired) {
		t.Errorf("err = %v, want ErrExpired", err)
	}
}

func TestContinueVerifyMissingCode(t *testing.T) {
	t.Parallel()
	a, _, _ := newFixture(t, time.Now())
	_, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{}},
	})
	if !errors.Is(err, emailotp.ErrCodeMissing) {
		t.Errorf("err = %v, want ErrCodeMissing", err)
	}
}

func TestContinueRequiresSubject(t *testing.T) {
	t.Parallel()
	a, _, _ := newFixture(t, time.Now())
	_, err := a.Continue(context.Background(), authn.ContinueInput{})
	if !errors.Is(err, emailotp.ErrSubjectRequired) {
		t.Errorf("err = %v, want ErrSubjectRequired", err)
	}
}

// TestContinueVerifySuccessStampsConsumedAt asserts the record is
// persisted with a non-zero ConsumedAt after a successful redeem so a
// transient Delete failure cannot leave a re-redeemable record.
func TestContinueVerifySuccessStampsConsumedAt(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, mailer, recStore := newFixture(t, now)

	code := driveSendStep(t, a, mailer, "sub-1")
	step, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: code}},
	})
	if err != nil {
		t.Fatalf("Continue (verify): %v", err)
	}
	if step.Result == nil {
		t.Fatalf("expected Result, got %+v", step)
	}
	rec, gerr := recStore.Get(context.Background(), "sub-1")
	if gerr != nil {
		t.Fatalf("Get persisted record after success: %v", gerr)
	}
	if rec.ConsumedAt.IsZero() {
		t.Error("ConsumedAt is zero after successful verify; record left re-redeemable")
	}
}

// TestContinueVerifyReplayRejected asserts a second verify against the
// same code (e.g. from a leaked SPA log) is rejected, exercising the
// ConsumedAt guard added for H-AUTHN-1.
// TestContinueVerifyReplayRejected pins single-use on the email-delivered
// OTP: a code that verified once is atomically consumed and a second
// submission of the same code is rejected. This is the OP's analogue of
// an email-delivered action link, whose one-time-use property must hold
// so an intercepted code cannot be redeemed a second time.
//
// Tracks: CVE-2026-37982 (another OP) — required-action email links
// (WebAuthn / TOTP enrollment) had broken one-time-use semantics, so an
// intercepted link replayed to enroll an attacker authenticator. The
// structural property this pins is that an email-delivered single-use
// credential is consume-once-then-reject on replay.
func TestContinueVerifyReplayRejected(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, mailer, _ := newFixture(t, now)

	code := driveSendStep(t, a, mailer, "sub-1")
	if _, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: code}},
	}); err != nil {
		t.Fatalf("first Continue: %v", err)
	}
	_, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: code}},
	})
	if !errors.Is(err, emailotp.ErrExpired) {
		t.Errorf("replay err = %v, want ErrExpired", err)
	}
}

// TestVerifyConsumedRecordRejectedDirect exercises the verifier-level
// ConsumedAt guard (the authenticator wraps it as ErrExpired).
func TestVerifyConsumedRecordRejectedDirect(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	v := &emailotp.Verifier{Clock: &emailotp.FakeClock{T: now}}
	rec := &store.EmailOTPRecord{
		Subject:    "sub-1",
		ExpiresAt:  now.Add(5 * time.Minute),
		ConsumedAt: now.Add(-time.Minute),
	}
	res, err := v.Verify(context.Background(), rec, "000000")
	if !errors.Is(err, emailotp.ErrConsumed) {
		t.Errorf("err = %v, want ErrConsumed", err)
	}
	if res == nil || res.Outcome != emailotp.OutcomeConsumed {
		t.Errorf("Outcome = %+v, want OutcomeConsumed", res)
	}
}

// consumeBlockedStore wraps a real [store.EmailOTPStore] and delegates all
// methods except Consume. When blockConsume is true, Consume lets a
// concurrent redemption win first — the record is consumed in the inner
// store — and returns [store.ErrAlreadyConsumed] to the current request.
type consumeBlockedStore struct {
	inner        store.EmailOTPStore
	blockConsume bool
}

func (s *consumeBlockedStore) Get(ctx context.Context, subject string) (*store.EmailOTPRecord, error) {
	return s.inner.Get(ctx, subject)
}

func (s *consumeBlockedStore) Put(ctx context.Context, r *store.EmailOTPRecord) error {
	return s.inner.Put(ctx, r)
}

func (s *consumeBlockedStore) CompareAndSwap(ctx context.Context, previous, next *store.EmailOTPRecord) error {
	return s.inner.CompareAndSwap(ctx, previous, next)
}

func (s *consumeBlockedStore) Consume(ctx context.Context, r *store.EmailOTPRecord) error {
	if s.blockConsume {
		if err := s.inner.Consume(ctx, r); err != nil {
			return err
		}
		return store.ErrAlreadyConsumed
	}
	return nil
}

func (s *consumeBlockedStore) Delete(ctx context.Context, subject string) error {
	return s.inner.Delete(ctx, subject)
}

// TestContinueVerifyConsumeLostToRedemptionIsRefused pins the security
// invariant for the CAS-loss path in handleVerify: when the store's
// Consume loses the compare-and-set race to a concurrent redemption of the
// same code, the authenticator re-verifies against the consumed record,
// refuses the attempt as a terminal abort, and MUST NOT produce an
// interaction.Result, ensuring no subject is authenticated twice.
func TestContinueVerifyConsumeLostToRedemptionIsRefused(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	clock := &emailotp.FakeClock{T: now}
	inner := inmem.New(inmem.WithClock(clock))
	blocked := &consumeBlockedStore{inner: inner.EmailOTPs()}
	users := &fakeUsers{users: map[string]*store.User{
		"sub-1": {Subject: "sub-1", Claims: map[string]any{"email": "alice@example.com"}},
	}}
	mailer := &recordingMailer{}
	a, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer:         mailer,
		Store:          blocked,
		Users:          users,
		Clock:          clock,
		SendLatencyPad: -1,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	// Drive the send step; blockConsume is still false so Put works normally.
	code := driveSendStep(t, a, mailer, "sub-1")

	// Flip the toggle: a concurrent request now wins the Consume race.
	blocked.blockConsume = true

	step, err := a.Continue(context.Background(), authn.ContinueInput{
		Subject:    "sub-1",
		AuthTime:   now,
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: code}},
	})

	// Security invariant: the user must NOT be authenticated.
	if step.Result != nil {
		t.Errorf("CAS-loss path produced an authentication Result; no Result must be emitted: %+v", step.Result)
	}
	// A redeemed code reads as an expired one, the same answer a replay
	// gets, and ends the chain rather than counting as a wrong guess.
	if !errors.Is(err, emailotp.ErrExpired) {
		t.Errorf("err = %v, want ErrExpired", err)
	}
}

// TestHandleSend_ConcurrentRequestsReserveOneDelivery proves the send-slot
// reservation occurs before the mailer side effect. Every request starts from
// the same empty store; exactly one may create the challenge and send mail.
func TestHandleSend_ConcurrentRequestsReserveOneDelivery(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, mailer, _ := newFixture(t, now)

	const contenders = 12
	start := make(chan struct{})
	errs := make(chan error, contenders)
	var wg sync.WaitGroup
	for range contenders {
		wg.Go(func() {
			<-start
			_, err := a.Continue(context.Background(), authn.ContinueInput{
				Subject: "sub-1",
				Submission: interaction.FormSubmission{Values: map[string]string{
					emailotp.EmailFieldName: "alice@example.com",
				}},
			})
			errs <- err
		})
	}
	close(start)
	wg.Wait()
	close(errs)

	successes := 0
	for err := range errs {
		if err == nil {
			successes++
			continue
		}
		if !errors.Is(err, emailotp.ErrTooManyOutstanding) {
			t.Errorf("Continue concurrent send: %v, want ErrTooManyOutstanding", err)
		}
	}
	_, deliveries := mailer.snapshot()
	if successes != 1 || deliveries != 1 {
		t.Fatalf("successful reservations=%d deliveries=%d, want 1 each", successes, deliveries)
	}
}

// TestHandleVerify_ConcurrentWrongCodesRetainEveryFailure proves optimistic
// CAS retries turn each finite concurrent wrong guess into a monotonic counter
// increment instead of dropping all but the last writer.
func TestHandleVerify_ConcurrentWrongCodesRetainEveryFailure(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	a, mailer, records := newFixture(t, now)
	code := driveSendStep(t, a, mailer, "sub-1")
	wrong := "000000"
	if wrong == code {
		wrong = "999999"
	}

	const contenders = 8
	start := make(chan struct{})
	errs := make(chan error, contenders)
	var wg sync.WaitGroup
	for range contenders {
		wg.Go(func() {
			<-start
			_, err := a.Continue(context.Background(), authn.ContinueInput{
				Subject:    "sub-1",
				AuthTime:   now,
				Scratch:    emailotp.ScratchVerify,
				Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: wrong}},
			})
			errs <- err
		})
	}
	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		if !errors.Is(err, emailotp.ErrRetry) {
			t.Errorf("Continue concurrent wrong code: %v, want ErrRetry", err)
		}
	}
	rec, err := records.Get(context.Background(), "sub-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rec.FailedCount != contenders {
		t.Fatalf("FailedCount=%d, want %d", rec.FailedCount, contenders)
	}
}

// interposingEmailOTPStore commits an unrelated wrong-guess update — the
// write a concurrent request makes — just before the first Consume, so
// the Consume it then forwards carries a stale version.
type interposingEmailOTPStore struct {
	store.EmailOTPStore
	once sync.Once
}

func (s *interposingEmailOTPStore) Consume(ctx context.Context, r *store.EmailOTPRecord) error {
	s.once.Do(func() {
		current, err := s.Get(ctx, r.Subject)
		if err != nil {
			panic(err)
		}
		next := *current
		next.FailedCount++
		if err := s.CompareAndSwap(ctx, current, &next); err != nil {
			panic(err)
		}
	})
	return s.EmailOTPStore.Consume(ctx, r)
}

// TestContinueVerify_CorrectCodeSurvivesUnrelatedConflict pins that a
// valid code is redeemed when an unrelated update to the record commits
// between the read and the Consume: the conflict is re-verified against
// the latest record rather than ending the chain as an already-consumed
// code, while the same code submitted again is still refused.
func TestContinueVerify_CorrectCodeSurvivesUnrelatedConflict(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	clock := &emailotp.FakeClock{T: now}
	st := inmem.New(inmem.WithClock(clock))
	mailer := &recordingMailer{}
	a, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer: mailer,
		Store:  &interposingEmailOTPStore{EmailOTPStore: st.EmailOTPs()},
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
	in := authn.ContinueInput{
		Subject:    "sub-1",
		AuthTime:   now.Add(time.Second),
		Scratch:    emailotp.ScratchVerify,
		Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: code}},
	}
	step, err := a.Continue(context.Background(), in)
	if err != nil || step.Result == nil {
		t.Fatalf("Continue with a valid code after an unrelated conflict: step=%+v err=%v, want a Result", step, err)
	}
	if step, err := a.Continue(context.Background(), in); step.Result != nil || !errors.Is(err, authn.ErrFactorAbort) {
		t.Errorf("replayed code: step=%+v err=%v, want an ErrFactorAbort refusal and no Result", step, err)
	}
}
