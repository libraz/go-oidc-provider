package emailotp_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/emailotp"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// reloadFixture runs email OTP as the next step of a chain whose subject
// is already known.
type reloadFixture struct {
	auth    *emailotp.Authenticator
	o       *authn.Orchestrator
	st      authn.State
	clock   *emailotp.FakeClock
	mailer  *recordingMailer
	records store.EmailOTPStore
	backend *inmem.Store
}

func newReloadFixture(t *testing.T) *reloadFixture {
	t.Helper()
	clock := &emailotp.FakeClock{T: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
	backend := inmem.New(inmem.WithClock(clock))
	mailer := &recordingMailer{}
	auth, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer: mailer,
		Store:  backend.EmailOTPs(),
		Users: &fakeUsers{users: map[string]*store.User{
			"sub-1": {Subject: "sub-1", Claims: map[string]any{"email": "alice@example.com"}},
		}},
		Clock:          clock,
		SendLatencyPad: -1,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	// The known subject stands in for Primary, so only the rule step runs.
	flow, err := authn.CompileLoginFlow(authn.LoginFlowSpec{
		Primary: authn.LoginFlowStep{Kind: "primary", Authenticator: auth},
		Rules: []authn.LoginFlowRule{{
			When: func(authn.LoginFlowContext) bool { return true },
			Then: authn.LoginFlowStep{Kind: "email_otp", Authenticator: auth},
		}},
	})
	if err != nil {
		t.Fatalf("CompileLoginFlow: %v", err)
	}
	signer, err := authn.NewStateRefSigner(bytes.Repeat([]byte{0xAB}, 32))
	if err != nil {
		t.Fatalf("NewStateRefSigner: %v", err)
	}
	o, err := authn.New(authn.Config{LoginFlow: flow, StateRefSigner: signer})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &reloadFixture{
		auth:    auth,
		o:       o,
		st:      authn.State{InteractionUID: "uid-reload", Subject: "sub-1", ClientID: "client-1", AuthTime: clock.T},
		clock:   clock,
		mailer:  mailer,
		records: backend.EmailOTPs(),
		backend: backend,
	}
}

// tick advances the chain, with a submission when prompt is non-nil.
func (f *reloadFixture) tick(t *testing.T, prompt *interaction.Prompt, field, value string) interaction.Step {
	t.Helper()
	in := authn.Input{Now: f.clock.T}
	if prompt != nil {
		in.Submission = &interaction.FormSubmission{StateRef: prompt.StateRef, Values: map[string]string{field: value}}
	}
	st, step, err := f.o.Tick(context.Background(), f.st, in)
	if err != nil {
		t.Fatalf("Tick(%s): %v", field, err)
	}
	f.st = st
	return step
}

func (f *reloadFixture) load(t *testing.T) interaction.Step {
	t.Helper()
	return f.tick(t, nil, "", "")
}

// send drives the chain from its start to the code-entry screen.
func (f *reloadFixture) send(t *testing.T) interaction.Step {
	t.Helper()
	first := f.load(t)
	assertPromptType(t, first, emailotp.PromptTypeSend)
	verify := f.tick(t, first.Prompt, emailotp.EmailFieldName, "alice@example.com")
	assertPromptType(t, verify, emailotp.PromptTypeVerify)
	return verify
}

func assertPromptType(t *testing.T, step interaction.Step, want string) {
	t.Helper()
	if step.Prompt == nil || step.Prompt.Type != want {
		t.Fatalf("step = %+v, want the %s prompt", step, want)
	}
}

// TestReload_KeepsDeliveredCodeRedeemable pins that reloading the
// code-entry screen shows it again, sends no mail, leaves the record
// alone, and the delivered code still completes the step.
func TestReload_KeepsDeliveredCodeRedeemable(t *testing.T) {
	t.Parallel()

	f := newReloadFixture(t)
	verify := f.send(t)
	before, err := f.records.Get(context.Background(), "sub-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	f.clock.T = f.clock.T.Add(10 * time.Second)
	reloaded := f.load(t)
	assertPromptType(t, reloaded, emailotp.PromptTypeVerify)
	if !reflect.DeepEqual(reloaded.Prompt.Data, verify.Prompt.Data) {
		t.Errorf("reloaded data = %+v, want %+v", reloaded.Prompt.Data, verify.Prompt.Data)
	}
	after, err := f.records.Get(context.Background(), "sub-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !reflect.DeepEqual(after, before) {
		t.Errorf("record after the reload = %+v, want it untouched: %+v", after, before)
	}
	msg, sent := f.mailer.snapshot()
	if sent != 1 {
		t.Fatalf("mails sent = %d, want 1", sent)
	}
	if done := f.tick(t, reloaded.Prompt, emailotp.CodeFieldName, msg.Code); done.Result == nil {
		t.Fatalf("delivered code after the reload = %+v, want the Result", done)
	}
}

// TestReload_ExpiredCodeRestartsAtSend pins that a reload after the code
// expired falls back to the send screen.
func TestReload_ExpiredCodeRestartsAtSend(t *testing.T) {
	t.Parallel()

	f := newReloadFixture(t)
	f.send(t)
	f.clock.T = f.clock.T.Add(emailotp.DefaultCodeTTL + time.Second)
	assertPromptType(t, f.load(t), emailotp.PromptTypeSend)
	if len(f.st.FactorScratch) != 0 {
		t.Errorf("FactorScratch = %v, want it cleared with the restart", f.st.FactorScratch)
	}
}

// TestReload_FreshAttemptStartsAtSend pins that a live record of another
// attempt does not skip the send screen: only this chain's scratch does.
func TestReload_FreshAttemptStartsAtSend(t *testing.T) {
	t.Parallel()

	f := newReloadFixture(t)
	start := f.st
	f.send(t)
	f.st = start
	assertPromptType(t, f.load(t), emailotp.PromptTypeSend)
	assertPromptType(t, f.load(t), emailotp.PromptTypeSend)
}

// TestResume_OnlyLiveRecord pins the states with nothing to resume, and
// that the cross-factor lock refuses a resume outright.
func TestResume_OnlyLiveRecord(t *testing.T) {
	t.Parallel()

	in := authn.BeginInput{Subject: "sub-1"}
	for _, tc := range []struct {
		name    string
		scratch []byte
		mutate  func(rec *store.EmailOTPRecord, now time.Time)
	}{
		{name: "consumed", scratch: emailotp.ScratchVerify, mutate: func(rec *store.EmailOTPRecord, now time.Time) { rec.ConsumedAt = now }},
		{name: "locked", scratch: emailotp.ScratchVerify, mutate: func(rec *store.EmailOTPRecord, now time.Time) { rec.LockedUntil = now.Add(time.Hour) }},
		{name: "foreign scratch", scratch: []byte{0x02}, mutate: func(*store.EmailOTPRecord, time.Time) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			f := newReloadFixture(t)
			f.send(t)
			rec, err := f.records.Get(ctx, "sub-1")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			tc.mutate(rec, f.clock.T)
			if err := f.records.Put(ctx, rec); err != nil {
				t.Fatalf("Put: %v", err)
			}
			if step, err := f.auth.Resume(ctx, in, tc.scratch); err != nil || step.Prompt != nil || step.Result != nil {
				t.Errorf("Resume = %+v, %v; want nothing to resume", step, err)
			}
		})
	}

	t.Run("cross-factor lock", func(t *testing.T) {
		t.Parallel()

		ctx := context.Background()
		f := newReloadFixture(t)
		f.send(t)
		counter, err := lockout.New(f.backend.AuthnLockouts(), f.clock)
		if err != nil {
			t.Fatalf("lockout.New: %v", err)
		}
		for range emailotp.LockThresholdShort {
			if _, err := counter.RecordFailure(ctx, "sub-1"); err != nil {
				t.Fatalf("RecordFailure: %v", err)
			}
		}
		if step, err := f.auth.WithLockout(counter).Resume(ctx, in, emailotp.ScratchVerify); !errors.Is(err, emailotp.ErrLocked) || step.Prompt != nil {
			t.Errorf("Resume = %+v, %v; want ErrLocked", step, err)
		}
	})
}
