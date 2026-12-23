package authn_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// resumableAuth is a probed factor that re-shows its code screen.
type resumableAuth struct {
	*probedAuth
}

func (resumableAuth) Resume(_ context.Context, _ authn.BeginInput, scratch []byte) (interaction.Step, error) {
	return interaction.Step{Prompt: &interaction.Prompt{Type: "myorg.code"}, Scratch: scratch}, nil
}

// TestLockoutStep_ResumeReachesWrappedFactor pins that the lockout wrapper
// passes a resume through, refuses it for a locked subject, and reports
// nothing to resume for a factor that cannot.
func TestLockoutStep_ResumeReachesWrappedFactor(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	clock := &lockoutClock{t: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
	counter, err := lockout.New(inmem.New(inmem.WithClock(clock)).AuthnLockouts(), clock)
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	resume := func(auth op.Authenticator) (interaction.Step, error) {
		t.Helper()
		resumer, ok := authn.WithLockoutCounter(auth, counter).(authn.StepResumer)
		if !ok {
			t.Fatal("the wrapped factor lost StepResumer")
		}
		return resumer.Resume(ctx, authn.BeginInput{Subject: lockoutSubject}, []byte("scratch"))
	}
	resumable := resumableAuth{probed(op.FactorTOTP, true)}

	step, err := resume(resumable)
	if err != nil || step.Prompt == nil || step.Prompt.Type != "myorg.code" || string(step.Scratch) != "scratch" {
		t.Errorf("Resume = %+v, %v; want the wrapped factor's screen", step, err)
	}
	if step, err := resume(probed(op.FactorTOTP, true)); err != nil || step.Prompt != nil || step.Result != nil {
		t.Errorf("Resume of a factor without it = %+v, %v; want nothing to resume", step, err)
	}

	for range 30 {
		if _, err := recordFailure(ctx, counter, lockoutSubject); err != nil {
			t.Fatalf("RecordFailure: %v", err)
		}
	}
	if step, err := resume(resumable); !errors.Is(err, authn.ErrFactorLocked) || step.Prompt != nil {
		t.Errorf("Resume while locked = %+v, %v; want ErrFactorLocked", step, err)
	}
}
