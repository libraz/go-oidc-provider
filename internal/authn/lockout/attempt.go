package lockout

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/op/store"
)

// settleTimeout bounds a counter write, which outlives the request.
const settleTimeout = 5 * time.Second

// Attempt is one credential check admitted by [Counter.Reserve]. It is
// counted as a failure from the start, so overlapping checks cannot exceed
// the threshold between them; the verdict then settles it through one of
// Fail, Succeed or Release. Callers defer Cancel, which returns the
// reservation when no verdict was reached and is a no-op otherwise.
//
// The reservation that reaches the threshold holds the lock while its
// check runs. A nil *Attempt, which a nil [Counter] admits, does nothing.
// An Attempt is not safe for concurrent use.
type Attempt struct {
	counter *Counter
	subject string
	out     Outcome
	settled bool

	// window is the second the count window it was reserved in opened at,
	// which no other window of the subject shares.
	window int64
}

// Reserve admits one credential check for subject, or returns [ErrLocked]
// while a lock is in force. The count, the window rollover and the lock
// stamp are one versioned compare-and-swap. A stale transition is
// recomputed from the latest record and retried up to [maxSwapAttempts]
// times; past that the check is refused with [ErrSwapContention], and a
// cancelled ctx aborts between tries.
//
// The swap itself ignores ctx's cancellation, so a client that hangs up
// cannot leave a reservation nobody settles. A backend that commits the swap
// and then reports a fault still can: that slot stays counted until the
// window ends or a success resets the count.
func (c *Counter) Reserve(ctx context.Context, subject string) (*Attempt, error) {
	if c == nil {
		return nil, nil //nolint:nilnil // a nil Attempt is the inert one.
	}
	if subject == "" {
		return nil, errors.New("lockout: subject required")
	}
	now := c.clock.Now()
	for range maxSwapAttempts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		expectedVersion, next, err := c.failureBase(ctx, subject)
		if err != nil {
			return nil, err
		}
		if next.LockedUntil.After(now) {
			return nil, ErrLocked
		}
		out := applyFailure(next, now)
		swapped, err := c.swap(ctx, expectedVersion, next)
		if err != nil {
			return nil, err
		}
		if swapped {
			return &Attempt{counter: c, subject: subject, out: out, window: next.FirstFailureAt.Unix()}, nil
		}
	}
	c.emitter.Emit(ctx, audit.Event{
		Name:    string(auditevent.AuditLockoutStalled),
		Level:   audit.LevelWarn,
		Message: "cross-factor lockout counter abandoned an attempt after losing every compare-and-swap; the failure was not counted",
		ActorID: subject,
	})
	return nil, ErrSwapContention
}

// swap commits next on a context that outlives the request.
func (c *Counter) swap(ctx context.Context, expected uint64, next *store.AuthnLockoutRecord) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
	defer cancel()
	return c.store.CompareAndSwap(ctx, expected, next)
}

// engaged reports whether this reservation stamped the lock. Reserve
// refuses a locked subject, so while the stamp stands no other
// reservation can have replaced it.
func (a *Attempt) engaged() bool { return !a.out.LockedUntil.IsZero() }

// Fail settles the attempt as a wrong guess. The reservation already
// counted it, so this only reports a lock it engaged. It does nothing once
// the attempt is settled.
func (a *Attempt) Fail(ctx context.Context) Outcome {
	if a == nil || a.settled {
		return Outcome{}
	}
	a.settled = true
	if a.engaged() {
		a.counter.emitter.Emit(ctx, audit.Event{
			Name:    string(auditevent.AuditLockoutEngaged),
			Level:   audit.LevelWarn,
			Message: "cross-factor lockout engaged",
			ActorID: a.subject,
		})
	}
	return a.out
}

// Succeed settles the attempt as a correct credential and clears the
// count. It returns [ErrLocked], and leaves the record intact, when
// another attempt engaged the lock meanwhile; unless [Attempt.Verdict]
// passed before, the caller MUST NOT accept the credential on any error.
// When another writer commits first, only this attempt's own reservation is
// returned, so a concurrent failure is never erased.
func (a *Attempt) Succeed(ctx context.Context) error {
	return a.accept(ctx, func(rec *store.AuthnLockoutRecord, try int) {
		if try > 0 {
			a.refund(rec)
			return
		}
		rec.FailedCount = 0
		rec.FirstFailureAt = afterReset(rec.FirstFailureAt)
		rec.LockedUntil = time.Time{}
	})
}

// Release is [Attempt.Succeed] for a factor whose success does not clear
// the failures counted before it.
func (a *Attempt) Release(ctx context.Context) error {
	return a.accept(ctx, func(rec *store.AuthnLockoutRecord, _ int) { a.refund(rec) })
}

func (a *Attempt) accept(ctx context.Context, apply func(rec *store.AuthnLockoutRecord, try int)) error {
	if a == nil {
		return nil
	}
	err := a.rewrite(ctx, func(rec *store.AuthnLockoutRecord, try int) error {
		if !a.engaged() && rec.LockedUntil.After(a.counter.clock.Now()) {
			return ErrLocked
		}
		apply(rec, try)
		return nil
	})
	a.settled = err == nil || errors.Is(err, ErrLocked)
	return err
}

// Cancel returns the reservation of a check that reached no verdict. It
// also runs for a request that has gone away. A store fault here leaves
// the attempt counted and is logged.
func (a *Attempt) Cancel(ctx context.Context) {
	if a == nil || a.settled {
		return
	}
	a.settled = true
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
	defer cancel()
	err := a.rewrite(ctx, func(rec *store.AuthnLockoutRecord, _ int) error {
		a.refund(rec)
		return nil
	})
	if err != nil {
		a.counter.logger.WarnContext(ctx, "lockout: an attempt without a verdict could not be returned; it stays counted as a failure",
			slog.String("subject", a.subject), slog.Any("error", err))
	}
}

// refund takes this attempt's reservation back out of rec. A reset or a new
// window has already dropped it, and the count then holds only others. A later
// window always has a later anchor, so one a store lost or truncated still
// counts as this window: correct sign-ins must not add up to a lock.
func (a *Attempt) refund(rec *store.AuthnLockoutRecord) {
	if rec.FirstFailureAt.Unix() > a.window {
		return
	}
	if rec.FailedCount > 0 {
		rec.FailedCount--
	}
	if a.engaged() {
		rec.LockedUntil = time.Time{}
	}
}

// rewrite applies one compare-and-swap transition to the subject's
// record, re-reading after each lost swap. A record that is gone has
// nothing left to settle.
func (a *Attempt) rewrite(ctx context.Context, apply func(rec *store.AuthnLockoutRecord, try int) error) error {
	for try := range maxSwapAttempts {
		rec, err := a.counter.read(ctx, a.subject, true)
		if err != nil || rec == nil {
			return err
		}
		if err := apply(rec, try); err != nil {
			return err
		}
		swapped, err := a.counter.swap(ctx, rec.Version, rec)
		if err != nil || swapped {
			return err
		}
	}
	return ErrSwapContention
}
