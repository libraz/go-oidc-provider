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

// Admit maps [Counter.Reserve] onto the factor's sentinels. A nil
// receiver admits every attempt uncounted.
func (c *Counter) Admit(ctx context.Context, subject string, fe FactorErrors) (*Attempt, error) {
	a, err := c.Reserve(ctx, subject)
	if err != nil {
		return nil, fe.refusal("reserve", err)
	}
	return a, nil
}

// Wrong settles a as a wrong guess and returns the factor's terminal
// sentinel when it crossed a threshold, or nil when the guess is a
// recoverable retry.
func (a *Attempt) Wrong(ctx context.Context, fe FactorErrors) error {
	out := a.Fail(ctx)
	if out.ResetRequired {
		return fe.ResetRequired
	}
	if !out.LockedUntil.IsZero() {
		return fe.LockEngaged
	}
	return nil
}

// Verdict returns Locked when another attempt has engaged the lock since a
// was admitted. A factor asks once the credential checked out and before
// spending it, so a refused credential stays usable. The refused attempt
// stays counted, as one [Attempt.Accept] refuses does.
func (a *Attempt) Verdict(ctx context.Context, fe FactorErrors) error {
	if a == nil || a.engaged() {
		return nil
	}
	err := a.counter.GuardBegin(ctx, a.subject)
	a.settled = errors.Is(err, ErrLocked)
	return fe.refusal("verdict", err)
}

// Spent settles a after [Attempt.Verdict] passed and the credential was
// spent: the count is cleared. A lock engaged since the verdict stays in
// force without undoing the success.
func (a *Attempt) Spent(ctx context.Context, fe FactorErrors) error {
	err := a.Succeed(ctx)
	if errors.Is(err, ErrLocked) {
		return nil
	}
	return fe.refusal("reset", err)
}

// Accept maps [Attempt.Succeed] onto the factor's sentinels, for a factor
// whose check cannot be told apart from spending the credential: a success
// is refused with Locked when another attempt engaged the lock meanwhile.
func (a *Attempt) Accept(ctx context.Context, fe FactorErrors) error {
	return fe.refusal("reset", a.Succeed(ctx))
}
