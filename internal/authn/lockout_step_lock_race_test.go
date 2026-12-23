package authn_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// requireLocked fails unless lockoutSubject is locked on c.
func requireLocked(t *testing.T, c *lockout.Counter) {
	t.Helper()
	st, err := c.Status(context.Background(), lockoutSubject)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Locked {
		t.Error("the completion lifted the lock")
	}
}

// TestLockoutStep_LockDuringContinueRefusesResult pins that a counted
// external factor that completes after the lock engaged is refused and
// leaves the lock in force.
func TestLockoutStep_LockDuringContinueRefusesResult(t *testing.T) {
	t.Parallel()

	f := newLockoutStepFixture(t)
	f.next = func() (interaction.Step, error) {
		f.fail(t, lockout.ThresholdShort-1)
		return interaction.Step{Result: &interaction.Result{Subject: lockoutSubject}}, nil
	}
	step, err := f.submit()
	if !errors.Is(err, authn.ErrFactorLocked) {
		t.Fatalf("Continue err = %v, want ErrFactorLocked", err)
	}
	if step.Result != nil {
		t.Errorf("Result = %+v, want none under a lock", step.Result)
	}
	requireLocked(t, f.counter)
}

// TestRedirectLockout_LockDuringRoundTripRefusesResult is the same
// property for a counted redirect factor.
func TestRedirectLockout_LockDuringRoundTripRefusesResult(t *testing.T) {
	t.Parallel()

	counter := newRedirectLockoutCounter(t)
	r := newFakeRedirector()
	r.result = func(op.CallbackInput) (interaction.Result, error) {
		for i := range lockout.ThresholdShort - 1 {
			if _, err := recordFailure(context.Background(), counter, lockoutSubject); err != nil {
				t.Errorf("RecordFailure %d: %v", i+1, err)
			}
		}
		return interaction.Result{Subject: lockoutSubject, AuthTime: fakeNow()}, nil
	}
	res, err := authn.WithRedirectLockoutCounter(r, counter).Callback(context.Background(), op.CallbackInput{Subject: lockoutSubject})
	if !errors.Is(err, authn.ErrFactorLocked) {
		t.Fatalf("Callback err = %v, want ErrFactorLocked", err)
	}
	if res.Subject != "" {
		t.Errorf("Result = %+v, want none under a lock", res)
	}
	requireLocked(t, counter)
}
