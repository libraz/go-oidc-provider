package lockout

import (
	"context"
	"errors"
	"fmt"
)

// FactorErrors carries the sentinels a per-factor adapter surfaces for
// the cross-factor verdicts. Each factor keeps its own values so
// errors.Is identity stays per factor.
type FactorErrors struct {
	// Name prefixes wrapped error text, for example "totp".
	Name string

	// Locked is returned when the cross-factor lock is already in force.
	Locked error

	// ResetRequired is returned when a failure crossed the long threshold.
	ResetRequired error

	// LockEngaged is returned when a failure newly engaged the short lock.
	LockEngaged error
}

// Guard maps [Counter.GuardBegin] onto the factor's sentinels. A nil
// receiver means no shared counter is wired and never blocks.
func (c *Counter) Guard(ctx context.Context, subject string, fe FactorErrors) error {
	if c == nil {
		return nil
	}
	return fe.refusal("guard", c.GuardBegin(ctx, subject))
}

// refusal maps [ErrLocked] onto the factor's Locked sentinel and wraps
// any other error with the counter operation that raised it.
func (fe FactorErrors) refusal(op string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrLocked):
		return fe.Locked
	default:
		return fmt.Errorf("%s: lockout %s: %w", fe.Name, op, err)
	}
}

// RecordWrong records one wrong guess and returns the factor's terminal
// sentinel when it crossed a threshold, or nil when the guess is a
// recoverable retry. A nil receiver records nothing and returns nil.
func (c *Counter) RecordWrong(ctx context.Context, subject string, fe FactorErrors) error {
	if c == nil {
		return nil
	}
	out, err := c.RecordFailure(ctx, subject)
	if err != nil {
		return fmt.Errorf("%s: lockout record failure: %w", fe.Name, err)
	}
	if out.ResetRequired {
		return fe.ResetRequired
	}
	// A non-zero stamp is a lock in force: the counter reports an expired
	// one as zero, so no clock reading is needed here.
	if !out.LockedUntil.IsZero() {
		return fe.LockEngaged
	}
	return nil
}

// ResetOnSuccess maps [Counter.Reset] onto the factor's sentinels: it
// clears the counter after a successful verification, or returns the
// Locked sentinel when a lock is in force and the success must be
// refused. A nil receiver clears nothing.
func (c *Counter) ResetOnSuccess(ctx context.Context, subject string, fe FactorErrors) error {
	if c == nil {
		return nil
	}
	return fe.refusal("reset", c.Reset(ctx, subject))
}
