package lockout_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/store"
)

var (
	errFactorLocked  = errors.New("factor: locked")
	errFactorReset   = errors.New("factor: reset required")
	errFactorEngaged = errors.New("factor: lock engaged")

	testFactor = lockout.FactorErrors{
		Name:          "factor",
		Locked:        errFactorLocked,
		ResetRequired: errFactorReset,
		LockEngaged:   errFactorEngaged,
	}
)

func TestCounter_StatusFromOneRead(t *testing.T) {
	t.Parallel()
	c, _ := newFixture(t)
	ctx := context.Background()

	st, err := c.Status(ctx, "alice")
	if err != nil || st.Locked || st.Remaining != lockout.ThresholdShort {
		t.Fatalf("fresh Status = %+v, %v", st, err)
	}
	if _, err := recordFailure(ctx, c, "alice"); err != nil {
		t.Fatalf("RecordFailure: %v", err)
	}
	st, err = c.Status(ctx, "alice")
	if err != nil || st.Locked || st.Remaining != lockout.ThresholdShort-1 {
		t.Fatalf("Status after one failure = %+v, %v", st, err)
	}
	for range lockout.ThresholdShort - 1 {
		if _, err := recordFailure(ctx, c, "alice"); err != nil {
			t.Fatalf("RecordFailure: %v", err)
		}
	}
	st, err = c.Status(ctx, "alice")
	if err != nil || !st.Locked || st.LockedUntil.IsZero() || st.Remaining != 0 {
		t.Fatalf("locked Status = %+v, %v", st, err)
	}
}

func TestCounter_NilReceiverIsInert(t *testing.T) {
	t.Parallel()
	var c *lockout.Counter
	ctx := context.Background()

	if st, err := c.Status(ctx, "alice"); err != nil || st.Locked || st.Remaining != lockout.ThresholdShort {
		t.Errorf("nil Status = %+v, %v", st, err)
	}
	if err := c.Guard(ctx, "alice", testFactor); err != nil {
		t.Errorf("nil Guard = %v", err)
	}
	attempt, err := c.Admit(ctx, "alice", testFactor)
	if err != nil {
		t.Errorf("nil Admit = %v", err)
	}
	if err := attempt.Wrong(ctx, testFactor); err != nil {
		t.Errorf("nil Wrong = %v", err)
	}
	if err := attempt.Accept(ctx, testFactor); err != nil {
		t.Errorf("nil Accept = %v", err)
	}
	attempt.Cancel(ctx)
}

func TestCounter_FactorHelpersMapToFactorSentinels(t *testing.T) {
	t.Parallel()
	c, clock := newFixture(t)
	ctx := context.Background()

	var got error
	for range lockout.ThresholdShort {
		got = admit(t, c, "alice").Wrong(ctx, testFactor)
	}
	if !errors.Is(got, errFactorEngaged) {
		t.Fatalf("threshold failure = %v, want the lock-engaged sentinel", got)
	}
	if err := c.Guard(ctx, "alice", testFactor); !errors.Is(err, errFactorLocked) {
		t.Fatalf("Guard while locked = %v, want the factor's Locked sentinel", err)
	}
	if _, err := c.Admit(ctx, "alice", testFactor); !errors.Is(err, errFactorLocked) {
		t.Fatalf("Admit while locked = %v, want the factor's Locked sentinel", err)
	}
	clock.advance(lockout.DurationShort + time.Second)
	if err := admit(t, c, "alice").Accept(ctx, testFactor); err != nil {
		t.Fatalf("Accept after the lock expired: %v", err)
	}
	if err := c.Guard(ctx, "alice", testFactor); err != nil {
		t.Fatalf("Guard after reset = %v", err)
	}
	if err := admit(t, c, "alice").Wrong(ctx, testFactor); err != nil {
		t.Fatalf("first failure after reset = %v, want nil", err)
	}
}

// admit takes one attempt that the test expects to be allowed.
func admit(t *testing.T, c *lockout.Counter, subject string) *lockout.Attempt {
	t.Helper()
	attempt, err := c.Admit(context.Background(), subject, testFactor)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	return attempt
}

func TestAttempt_WrongReportsResetRequired(t *testing.T) {
	t.Parallel()
	clock := &fakeClock{t: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
	c, _ := newSeededCounter(t, clock, &store.AuthnLockoutRecord{
		Subject: "bob", FailedCount: lockout.ThresholdLong - 1, FirstFailureAt: clock.Now(),
	})

	got := admit(t, c, "bob").Wrong(context.Background(), testFactor)
	if !errors.Is(got, errFactorReset) {
		t.Fatalf("long-threshold failure = %v, want the reset-required sentinel", got)
	}
}
