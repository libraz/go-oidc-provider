package authn

import (
	"context"
	"errors"
	"log/slog"
	"time"

	opaudit "github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/authn/audit"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
)

// This file is the orchestrator's "audit" responsibility seam: the
// per-attempt success / failure event emitters that build an
// audit.Event from the orchestrator State and dispatch via
// [audit.FanOut] to the wrapped observer slice.
//
// Captcha events deliberately bypass these helpers — captcha is
// out-of-band from the brute-force / amr-history feed. Hard
// authenticator errors (store outage, codec misconfiguration) also
// bypass them; observers see only the paths on which a factor reached
// a judgement, observeFailure and observeLocked.
// [classifyFactorError] is what keeps that second exclusion true at
// every call site.

// credentialVerdict records what a factor's error says about the
// credential the user submitted. The distinction decides whether the
// attempt reaches the observer feed and the audit stream at all: both
// record judgements on presented credentials, and an authenticator that
// could not reach its backing store has judged nothing. Filing a fault
// as a credential failure makes an outage look like credential stuffing
// — the login-attempt counter climbs, and an embedder whose lockout
// policy is driven by the observer feed locks accounts out for the
// duration of the outage, against users who never submitted anything
// wrong.
type credentialVerdict uint8

const (
	// credentialUnevaluated is the zero value on purpose. An error no
	// rule classified has not been shown to be a judgement on the
	// credential, so the value nobody set is the one that keeps the
	// failure counters clean.
	credentialUnevaluated credentialVerdict = iota

	// credentialRejected means the factor evaluated the submission and
	// refused it: a wrong password, a wrong OTP code, an assertion whose
	// signature did not verify.
	credentialRejected

	// credentialLocked means the brute-force gate terminated the attempt
	// — either it refused before the factor evaluated anything, or the
	// rejection it just counted crossed the lockout threshold. The
	// verdict is separate from credentialRejected because the two answer
	// different questions for a risk feed: "this submission was wrong"
	// versus "this actor is now barred", and an observer that treats a
	// lock as one more wrong guess cannot tell an ongoing attack from
	// one the OP has already stopped.
	credentialLocked

	// credentialRejectedFinal means the factor evaluated the submission,
	// refused it, and the refusal ended the attempt: the wrong guess
	// that engaged the lock, or the one that made a reset required. It
	// is recorded exactly like credentialRejected, but the chain does
	// not offer a retry.
	credentialRejectedFinal
)

// classifyFactorError reads what an [Authenticator.Continue] error says
// about the credential. Three wrappers mark a judgement: [ErrFactorRetry]
// is the contract an authenticator uses to report "the submission was
// wrong, let the user try again", [ErrCredentialRejected] marks a
// terminal error that still followed a wrong guess, and
// [ErrFactorLocked] alone reports that the brute-force gate refused the
// attempt before anything was evaluated. Everything else (a store
// outage, a codec misconfiguration, a context deadline) is a
// chain-fatal error the HTTP layer surfaces unchanged, and it says
// nothing about what the user typed.
//
// The terminal checks run first, so a factor that wraps a retry
// sentinel alongside a terminal one still reports the terminal state.
func classifyFactorError(err error) credentialVerdict {
	if errors.Is(err, ErrCredentialRejected) {
		return credentialRejectedFinal
	}
	if errors.Is(err, ErrFactorLocked) {
		return credentialLocked
	}
	if errors.Is(err, ErrFactorRetry) {
		return credentialRejected
	}
	return credentialUnevaluated
}

// recordFactorFailure files one factor failure under the verdict that
// was reached about it. A rejection goes to the observer feed and the
// login.* / mfa.* audit names; a lockout goes to the observer feed
// only; a fault goes to the logger only, so the operator sees the
// cause without an outage being counted as failed authentication
// attempts, and a request its caller gave up on is recorded nowhere. It
// returns err, marked when the log already names it.
//
// The switch carries no default clause so the exhaustiveness check
// binds: a verdict added later has to choose its own stream rather than
// inheriting the credential-failure one.
func (o *Orchestrator) recordFactorFailure(
	ctx context.Context,
	st State,
	now time.Time,
	factor FactorType,
	verdict credentialVerdict,
	err error,
) error {
	switch verdict {
	case credentialRejected, credentialRejectedFinal:
		o.observeFailure(ctx, st, now, factor)
	case credentialLocked:
		o.observeLocked(ctx, st, now, factor)
	case credentialUnevaluated:
		if endpointsupport.CallerLeft(ctx, err) {
			return err
		}
		// An abort refuses the submission with a 4xx; anything else is a fault.
		slogLevel, level := slog.LevelError, opaudit.LevelError
		if errors.Is(err, ErrFactorAbort) {
			slogLevel, level = slog.LevelWarn, opaudit.LevelWarn
		}
		o.logger.Log(ctx, slogLevel, "authn: factor could not evaluate the submitted credential",
			slog.String("authenticator_type", string(factor)),
			slog.Any("error", err),
		)
		return opaudit.Logged(err, level)
	}
	return err
}

// observeSuccess fans out an [AttemptSuccess] event to every
// observer. The orchestrator does not retry on observer panics; the
// public-API contract is "non-blocking".
func (o *Orchestrator) observeSuccess(ctx context.Context, st State, now time.Time, factor FactorType) {
	audit.FanOut(ctx, o.logger, o.auditObservers, audit.Event{
		Subject:   st.Subject,
		ClientID:  st.ClientID,
		RemoteIP:  st.RemoteIP,
		UserAgent: st.UserAgent,
		Outcome:   audit.Success,
		Factor:    string(factor),
		At:        now,
	})
	o.emitAttempt(ctx, st, factor, true)
}

// observeFailure fans out an [AttemptFailure] event. Subject is
// intentionally blanked on the failure path to avoid enumeration via
// the observer feed.
func (o *Orchestrator) observeFailure(ctx context.Context, st State, now time.Time, factor FactorType) {
	audit.FanOut(ctx, o.logger, o.auditObservers, audit.Event{
		ClientID:  st.ClientID,
		RemoteIP:  st.RemoteIP,
		UserAgent: st.UserAgent,
		Outcome:   audit.Failure,
		Factor:    string(factor),
		Reason:    "attempt.invalid_credentials",
		At:        now,
	})
	o.emitAttempt(ctx, st, factor, false)
}

// observeLocked fans out an [AttemptLocked] event: the brute-force gate,
// not the credential itself, is what ended this attempt. Subject is
// blanked for the same reason observeFailure blanks it — a lock confirms
// the account exists, so carrying the subject would make the feed an
// enumeration oracle.
//
// Unlike the other two helpers this one does NOT reach [emitAttempt].
// The login.* / mfa.* pair counts evaluated credential submissions, and
// a locked subject retrying produces refusals that never reached a
// factor; filing them there would inflate the failed-login metric with
// events that are not guesses. The guess that engaged the lock is not
// one of these: it was evaluated, so it arrives as
// [credentialRejectedFinal] and is reported through observeFailure.
func (o *Orchestrator) observeLocked(ctx context.Context, st State, now time.Time, factor FactorType) {
	audit.FanOut(ctx, o.logger, o.auditObservers, audit.Event{
		ClientID:  st.ClientID,
		RemoteIP:  st.RemoteIP,
		UserAgent: st.UserAgent,
		Outcome:   audit.Locked,
		Factor:    string(factor),
		Reason:    "attempt.locked",
		At:        now,
	})
}

// Reasons a login step could not begin, reported as the "reason" extra
// of [auditevent.AuditLoginStepBeginFailed].
const (
	beginFailedNotEnrolled        = "not_enrolled"
	beginFailedAborted            = "aborted"
	beginFailedLocked             = "locked"
	beginFailedNotEnrolledSkipped = "not_enrolled_skipped"
	beginFailedError              = "error"
	beginFailedRedirectURLInvalid = "redirect_url_invalid"
)

// reportBeginFailure files a step whose Begin returned err. A cancelled
// request reports nothing: the caller went away, the step did not fail.
// The refinements of [ErrFactorAbort] are tested before it.
func (o *Orchestrator) reportBeginFailure(ctx context.Context, st State, kind string, err error) {
	var reason string
	switch {
	case endpointsupport.CallerLeft(ctx, err):
		return
	case errors.Is(err, ErrFactorNotEnrolled):
		reason = beginFailedNotEnrolled
	case errors.Is(err, ErrFactorLocked):
		reason = beginFailedLocked
	case errors.Is(err, ErrFactorAbort):
		reason = beginFailedAborted
	default:
		reason = beginFailedError
	}
	o.emitStepBeginFailed(ctx, st, kind, reason)
}

// actorSubject is the subject an audit record or log line may attribute
// the attempt to. Until a factor completes, a chain that must
// re-authenticate names only a chooser-bound subject and a Registration
// chain names none: the entry session's user may not be who is typing.
func actorSubject(st State) string {
	if len(st.Factors) == 0 && (st.Registration || (st.ReauthRequired && !st.ChooserBoundSubject)) {
		return ""
	}
	return st.Subject
}

// emitStepBeginFailed reports that the step of kind did not begin, with
// [actorSubject] as the actor.
func (o *Orchestrator) emitStepBeginFailed(ctx context.Context, st State, kind, reason string) {
	level := opaudit.LevelWarn
	if reason == beginFailedNotEnrolledSkipped {
		level = opaudit.LevelInfo
	}
	o.auditEmitter.Emit(ctx, opaudit.Event{
		Name:      string(auditevent.AuditLoginStepBeginFailed),
		Level:     level,
		Message:   "login step did not begin",
		ActorID:   actorSubject(st),
		ClientID:  st.ClientID,
		IP:        st.RemoteIPString(),
		UserAgent: st.UserAgent,
		Extras:    map[string]any{"step_kind": kind, "reason": reason},
	})
}

// emitAttempt reports the same outcome to the OP-wide audit stream
// under the shared catalogue's login.* / mfa.* vocabulary.
//
// Both observe helpers funnel through here rather than emitting at
// their call sites, because "one event per resolved factor" is the
// invariant that makes the login_attempts metric mean anything —
// spreading the emission across call sites is how one of them ends up
// double-counting a retry.
//
// # Which name a factor gets
//
// The distinction between a primary factor and an additional one is
// read off [AuthContext.Methods] rather than from a configured
// position, because the LoginFlow path chooses factors at runtime and
// has no fixed ordering to consult. An entry session standing in for
// Primary counts as one method, so a step-up on a reused session is an
// additional factor. The count is authoritative at both call sites, but
// for opposite reasons: observeSuccess runs after the factor has been
// appended, so the first success sees exactly one method, while
// observeFailure runs before any append, so a primary failure sees
// none. Nothing else in the orchestrator may reorder those two
// operations without changing what these events mean.
//
// # Subject on the failure path
//
// The observer feed blanks Subject on failure so an embedder policy
// hook cannot be turned into a user-enumeration oracle. This stream
// carries it once the chain has bound one ([actorSubject]). The two are
// not in tension: the observer feed runs inside the attempt and its
// output can steer the response, whereas the audit stream reaches the
// embedder's own sink and nothing on the wire. Withholding the subject here would leave the record unable to
// answer the one question a failed-login audit exists for — which
// account was being guessed at.
func (o *Orchestrator) emitAttempt(ctx context.Context, st State, factor FactorType, success bool) {
	methods := o.AuthContext(st).Methods
	name, level, message := auditevent.AuditLoginSuccess, opaudit.LevelInfo, "primary authentication factor succeeded"
	switch {
	case success && methods > 1:
		name, message = auditevent.AuditMFASuccess, "additional authentication factor succeeded"
	case !success && methods > 0:
		name, level, message = auditevent.AuditMFAFailed, opaudit.LevelWarn, "additional authentication factor failed"
	case !success:
		name, level, message = auditevent.AuditLoginFailed, opaudit.LevelWarn, "primary authentication factor failed"
	}
	o.auditEmitter.Emit(ctx, opaudit.Event{
		Name:      string(name),
		Level:     level,
		Message:   message,
		ActorID:   actorSubject(st),
		ClientID:  st.ClientID,
		IP:        st.RemoteIPString(),
		UserAgent: st.UserAgent,
		Extras:    map[string]any{"factor": string(factor)},
	})
}
