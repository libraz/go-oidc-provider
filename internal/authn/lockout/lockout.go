// Package lockout exposes a small helper that aggregates per-subject
// authentication failures across factor types (TOTP, email-OTP, ...) so
// an attacker cannot pivot between factors to double their brute-force
// budget. The helper sits in front of the per-factor verifiers: each
// factor's adapter takes an [Attempt] from [Counter.Reserve] before it
// evaluates a credential and settles it with the verdict. The failure is
// counted at that point, not after the check, so the threshold bounds the
// guesses evaluated however many run at once. A success counts only if no
// other attempt has engaged the lock in the meantime.
//
// The thresholds match the per-factor counter (24-hour rolling window,
// 1-hour lockout at FailedCount >= 30, 24-hour lockout + reset signal at
// FailedCount >= 90) so the cross-factor row reads identically to the
// per-factor record. The values are intentionally not exposed as
// configuration: tuning them per-deployment would silently weaken the
// defence and make incident response harder to reason about.
package lockout

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

const (
	// maxSwapAttempts bounds the compare-and-swap loop in
	// [Counter.Reserve]. Losing the swap is a normal outcome, so
	// without a bound a burst of concurrent failed logins against one
	// subject keeps re-reading and re-swapping: the brute-force gate
	// would amplify the attack into store round trips instead of
	// damping it. The bound sits above the per-factor verifiers' own
	// retry cap because the cross-factor row is a single hot row shared
	// by every factor of one subject, so it sees more concurrent
	// writers than any per-factor record.
	maxSwapAttempts = 32
)

// Sentinel errors. Returned values are wrapped through [errors.Is] so
// the per-factor adapter can dispatch on them without string matching.
var (
	// ErrLocked is returned by [Counter.GuardBegin], [Counter.Reserve]
	// and the accepting [Attempt] methods when the cross-factor
	// LockedUntil stamp is in the future. The per-factor adapter surfaces
	// it to the orchestrator; legacy per-factor lock errors continue to
	// flow alongside (a record locked by either gate is locked).
	ErrLocked = errors.New("lockout: cross-factor brute-force lock active")

	// ErrSwapContention is returned when the versioned compare-and-swap
	// lost [maxSwapAttempts] times in a row. From [Counter.Reserve] the
	// attempt has NOT been counted, so the caller MUST NOT evaluate the
	// credential: a counter that cannot commit is a counter that cannot
	// defend, and sustained contention on one subject's row is itself an
	// attack signal. The
	// counter raises [auditevent.AuditLockoutStalled] on the same path
	// so that signal reaches an operator, because the returned error
	// only reaches the one caller whose attempt was abandoned.
	ErrSwapContention = errors.New("lockout: failure counter contended, attempt not recorded")
)

// Store contract violations. A store that answers a Get with a nil
// record and a nil error, with another subject's row, or with an
// unversioned row breaks the [store.AuthnLockoutStore] contract; every
// read path fails closed on it instead of dereferencing nil or trusting
// the row.
var (
	errNilRecord   = errors.New("lockout: store returned nil record without error")
	errZeroVersion = errors.New("lockout: persisted record has zero version")
)

// checkRecord validates a record the store returned alongside a nil
// error. version reports whether the caller needs a usable CAS version
// (the read-only paths do not).
func checkRecord(rec *store.AuthnLockoutRecord, subject string, version bool) error {
	if rec == nil {
		return errNilRecord
	}
	if err := lookup.Verify(rec, subject, func(r *store.AuthnLockoutRecord) string { return r.Subject }); err != nil {
		return fmt.Errorf("lockout: load record: %w", err)
	}
	if version && rec.Version == 0 {
		return errZeroVersion
	}
	return nil
}

// Outcome reports the cross-factor counter's verdict on a single failed
// attempt. The per-factor adapter reads the fields to decide whether to
// surface a soft retry, a lockout, or a reset-required signal upstream.
type Outcome struct {
	// FailedCount is the post-increment cumulative count across every
	// factor in the rolling window.
	FailedCount int

	// LockedUntil is the wall-clock time the cross-factor lock expires.
	// Zero when the count has not crossed any threshold, otherwise
	// strictly after the clock reading the transition was evaluated
	// against, so a non-zero value alone means "locked right now".
	LockedUntil time.Time

	// ResetRequired reports whether the count crossed the long
	// threshold. The per-factor adapter MUST surface this to the
	// orchestrator so the chain terminates and the user is routed
	// through the recovery flow.
	ResetRequired bool
}

// Counter is the cross-factor brute-force gate. The struct is
// immutable after construction; every method is safe for concurrent
// use and delegates persistence to [store.AuthnLockoutStore].
//
// The zero value is not usable: callers MUST go through [New].
type Counter struct {
	store   store.AuthnLockoutStore
	clock   timex.Clock
	emitter audit.Emitter
	logger  *slog.Logger
}

// New constructs a [Counter] backed by lockoutStore. clock supplies the
// wall-clock reading used to evaluate window rollover and stamp
// LockedUntil; nil falls back to [timex.SystemClock]. The function
// returns an error when lockoutStore is nil so a misconfigured
// deployment fails at op.New time rather than on the first verify.
func New(lockoutStore store.AuthnLockoutStore, clock timex.Clock) (*Counter, error) {
	if lockoutStore == nil {
		return nil, errors.New("lockout: store is required")
	}
	return &Counter{
		store: lockoutStore, clock: timex.OrSystem(clock), emitter: audit.Discard(), logger: panicsafe.Logger(nil),
	}, nil
}

// WithEmitter returns a copy of c that reports abandoned attempts to e.
// A nil emitter leaves the counter silent, so callers can pass an
// optional sink through unconditionally.
//
// The counter emits two events: [auditevent.AuditLockoutStalled] from
// [Counter.Reserve] on the contention path, and
// [auditevent.AuditLockoutEngaged] from [Attempt.Fail] when a wrong guess
// engaged a lock. The failure itself — and a reset becoming required — is
// returned to the caller in the [Outcome]; the authenticator turns it into a
// terminal error marked authn.ErrCredentialRejected, and the
// orchestrator files that guess under login.* / mfa.* like any other
// rejected credential. The contention path is different because it has
// no caller-visible verdict to carry the signal: the attempt is rejected
// without being counted, so the subject's failure budget silently stops
// advancing and nothing downstream can tell. The engaged event exists
// because a locked password attempt is answered like a wrong password,
// leaving the operator no other trace of the lock.
//
// Reporting a counted failure is therefore the authenticator chain's
// job rather than this helper's: the orchestrator raises the login.* /
// mfa.* pair once the factor resolves. Do not route that reporting
// through here — one event per factor attempt belongs where the attempt
// is judged, and emitting from both places would double-count.
func (c *Counter) WithEmitter(e audit.Emitter) *Counter {
	if e == nil {
		return c
	}
	next := *c
	next.emitter = e
	return &next
}

// WithLogger returns a copy of c that writes to l the faults no caller sees,
// such as a reservation [Attempt.Cancel] could not return. A nil l discards
// them.
func (c *Counter) WithLogger(l *slog.Logger) *Counter {
	next := *c
	next.logger = panicsafe.Logger(l)
	return &next
}

// Status is a point-in-time reading of the cross-factor counter for one
// subject, taken from a single store read.
type Status struct {
	// Locked reports whether the cross-factor lock is in force.
	Locked bool

	// LockedUntil is the lock expiry; zero when Locked is false.
	LockedUntil time.Time

	// Remaining is how many failed submissions are left before the short
	// lock takes effect; zero while Locked.
	Remaining int
}

// read loads subject's record for a read-only or reset path. It returns
// nil without an error for an empty subject or a subject with no record;
// a record that breaks the store contract surfaces as an error. version
// reports whether the caller needs a usable CAS version.
func (c *Counter) read(ctx context.Context, subject string, version bool) (*store.AuthnLockoutRecord, error) {
	if subject == "" {
		return nil, nil //nolint:nilnil // no subject means no record, which is a valid state.
	}
	rec, err := c.store.Get(ctx, subject)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil //nolint:nilnil // an absent record is a valid state.
		}
		return nil, err
	}
	if err := checkRecord(rec, subject, version); err != nil {
		return nil, err
	}
	return rec, nil
}

// Status reports the lock state and the remaining attempt budget of
// subject from one store read. A nil receiver, an empty subject and a
// missing record all report the full budget, unlocked: nothing has been
// spent. A window that has rolled over reads as unspent for the same
// reason the next failure would reset it. A record that breaks the store
// contract surfaces as an error alongside the zero Status.
func (c *Counter) Status(ctx context.Context, subject string) (Status, error) {
	full := Status{Remaining: ThresholdShort}
	if c == nil {
		return full, nil
	}
	rec, err := c.read(ctx, subject, false)
	if err != nil {
		return Status{}, err
	}
	if rec == nil {
		return full, nil
	}
	now := c.clock.Now()
	if rec.LockedUntil.After(now) {
		return Status{Locked: true, LockedUntil: rec.LockedUntil}, nil
	}
	spent := rec.FailedCount
	if WindowExpired(rec.FirstFailureAt, now) {
		spent = 0
	}
	return Status{Remaining: max(ThresholdShort-spent, 0)}, nil
}

// GuardBegin returns [ErrLocked] when the cross-factor LockedUntil
// stamp is in the future. The per-factor adapter calls it on every
// Begin (and at the top of Continue) so a locked subject sees a
// uniform lockout response across factors. A missing record returns
// nil — a first-time-ever subject has no lock. A record that breaks the
// store contract surfaces as an error rather than as an implicit
// "unlocked".
func (c *Counter) GuardBegin(ctx context.Context, subject string) error {
	st, err := c.Status(ctx, subject)
	if err != nil {
		return err
	}
	if st.Locked {
		return ErrLocked
	}
	return nil
}

// failureBase returns the record the next failure is applied to and the
// version its swap must expect.
func (c *Counter) failureBase(ctx context.Context, subject string) (uint64, *store.AuthnLockoutRecord, error) {
	prior, err := c.store.Get(ctx, subject)
	if errors.Is(err, store.ErrNotFound) {
		return 0, &store.AuthnLockoutRecord{Subject: subject}, nil
	}
	if err != nil {
		return 0, nil, err
	}
	if err := checkRecord(prior, subject, true); err != nil {
		return 0, nil, err
	}
	return prior.Version, prior, nil
}

// applyFailure folds one failure into next, an unlocked record, and
// reports the verdict. The stamp it leaves is zero or strictly after now,
// so a lock that has run out never survives a transition.
func applyFailure(next *store.AuthnLockoutRecord, now time.Time) Outcome {
	if WindowExpired(next.FirstFailureAt, now) {
		next.FailedCount = 0
	}
	// A count without an anchor is kept: dropping it would never lock.
	if next.FailedCount == 0 || next.FirstFailureAt.IsZero() {
		next.FirstFailureAt = openWindow(next.FirstFailureAt, now)
	}
	if next.FailedCount < math.MaxInt {
		next.FailedCount++
	}

	out := Outcome{FailedCount: next.FailedCount}
	out.LockedUntil, out.ResetRequired = Escalate(next.FailedCount, now)
	next.LockedUntil = out.LockedUntil
	return out
}

// openWindow returns the anchor of a window opened at now over a record that
// holds anchor. Whole seconds survive a store that keeps no finer time. It is
// ahead of now only while [afterReset] is.
func openWindow(anchor, now time.Time) time.Time {
	if anchor.After(now) {
		now = anchor
	}
	return now.Truncate(time.Second)
}

// afterReset returns the earliest anchor of the window after a reset: one
// second past the reset window, so an [Attempt] can tell the two apart. Only
// an accepted credential moves it, so it runs ahead of the clock by at most
// one second per success within the current second.
func afterReset(anchor time.Time) time.Time {
	return anchor.Truncate(time.Second).Add(time.Second)
}
