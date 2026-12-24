package emailotp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/lookup"
	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// Prompt-type identifiers and form-field names. Exported so
// embedders and SPA tests reference the canonical strings without a
// stringly-typed copy. The values are part of the orchestrator's
// stable wire surface and treated as a freeze point.
const (
	// PromptTypeSend is [interaction.Prompt.Type] for the first
	// screen (collect email).
	PromptTypeSend = "auth.email_otp.send"

	// PromptTypeVerify is [interaction.Prompt.Type] for the second
	// screen (collect code).
	PromptTypeVerify = "auth.email_otp.verify"

	// EmailFieldName is the [interaction.FieldSpec.Name] for the
	// email input on the send screen.
	EmailFieldName = "email"

	// CodeFieldName is the [interaction.FieldSpec.Name] for the
	// code input on the verify screen.
	CodeFieldName = "code"
)

const (
	// emailMaxLen is the byte cap the orchestrator enforces on the
	// email field. RFC 5321 §4.5.3.1.3 limits SMTP path length to
	// 256 octets; 254 is the conventional usable cap and matches
	// the constraint major MTAs apply.
	emailMaxLen = 254

	// codeLen is both the minimum and maximum byte length the
	// verify field accepts. The orchestrator rejects submissions
	// outside the bound before the authenticator runs, so a wrong-
	// length field never reaches [Verifier.Verify].
	codeLen = codeDigits
)

// scratchVerify is the [interaction.Step.Scratch] payload set on the
// verify-prompt step. The orchestrator round-trips Scratch through
// state without inspection; the authenticator uses it as a step
// discriminator (so a malicious SPA cannot skip the send step by
// posting a code field straight to a fresh chain).
//
//nolint:gochecknoglobals // sentinel marker; declared once to avoid per-call allocations.
var scratchVerify = []byte{0x01}

// Sentinel errors. The field and account-state errors wrap
// [authn.ErrFactorAbort] so the HTTP layer answers them with a 4xx; the
// rest are construction or wiring faults.
var (
	ErrSubjectRequired = errors.New("emailotp: subject is required")
	ErrEmailMissing    = fmt.Errorf("emailotp: email field is missing: %w", authn.ErrFactorAbort)
	ErrCodeMissing     = fmt.Errorf("emailotp: code field is missing: %w", authn.ErrFactorAbort)
	ErrEmailNotBound   = fmt.Errorf("emailotp: subject has no bound email claim: %w", authn.ErrFactorNotEnrolled)
	ErrMailerRequired  = errors.New("emailotp: mailer is required")
	ErrStoreRequired   = errors.New("emailotp: store is required")
	ErrUsersRequired   = errors.New("emailotp: user store is required")

	// ErrTooManyOutstanding is returned by [Authenticator.Continue]
	// when the resend rate limit is hit: either the previous send
	// happened too recently (per [resendMinInterval]) or the rolling
	// window cap has been reached (per [resendWindow] /
	// [resendWindowCap]). It wraps [authn.ErrFactorAbort], so the
	// interaction ends with a terminal 400 rather than a re-prompt.
	ErrTooManyOutstanding = fmt.Errorf("emailotp: too many outstanding send attempts: %w", authn.ErrFactorAbort)

	// ErrRetry is returned by [Authenticator.Continue] on a recoverable
	// wrong-code submission at the verify step. It wraps
	// [authn.ErrFactorRetry] so the orchestrator observes the failure
	// through the [authn.LoginAttemptObserver] feed and advances the
	// shared brute-force counter — the same path the password factor
	// takes on a wrong guess. Returning a nil-error re-prompt here
	// instead would leave 2FA guesses invisible to SIEM and the captcha
	// step-up gate.
	ErrRetry = fmt.Errorf("emailotp: wrong code: %w", authn.ErrFactorRetry)

	// ErrDeliver is returned by [Authenticator.Continue] when the
	// [Mailer] fails to hand off the code. It is a distinct sentinel so
	// the send step can apply the constant-time latency pad to the
	// delivery-failure branch as well, keeping the matched-email
	// response indistinguishable in timing from the unmatched-email
	// branch.
	ErrDeliver = errors.New("emailotp: code delivery failed")
)

const (
	// resendMinInterval is the minimum elapsed time between two
	// consecutive send-OTP submissions for the same subject. Anything
	// shorter is rejected as [ErrTooManyOutstanding]. Thirty seconds
	// is the conventional floor across IAM products: long enough to
	// stop SMTP-cost amplification, short enough that a user who
	// notices a typo in their address can correct it without an
	// awkward wait.
	resendMinInterval = 30 * time.Second

	// resendWindow is the rolling window anchored at
	// [store.EmailOTPRecord.SendWindowStart]. The authenticator
	// permits at most [resendWindowCap] sends during this window;
	// the next send after the window expires resets both the anchor
	// and the count.
	resendWindow = 1 * time.Hour

	// resendWindowCap is the upper bound on send events within
	// [resendWindow]. Five matches the brute-force defence applied
	// to verify failures and is well above
	// the legitimate-user count (one resend per typo, occasional
	// retransmits) while keeping the SMTP cost amplification small.
	resendWindowCap = 5

	// recordRetention is how long a record stays readable via
	// [store.EmailOTPStore.Get] after the last write, independent of the
	// code's ExpiresAt. It equals the 24-hour brute-force window (the
	// longest rate-limit / lockout horizon on the record) so the resend
	// cap and the failure counter survive a code that expired mid-attack;
	// dropping the record at code expiry would silently reset both. Every
	// write re-stamps RetainUntil from the current clock, so retention
	// always covers whichever window is still live.
	recordRetention = lockout.CounterWindow

	// constantSendLatency is the minimum total elapsed wall time
	// [handleSend] returns after, regardless of whether the supplied
	// email matched the subject's bound address. The pad defends
	// against user enumeration: an attacker that times the send response would
	// otherwise observe a faster reply when the subject has no bound
	// address (the mailer call is skipped) and enumerate registered
	// addresses. The value is the order of an SMTP submission round
	// trip on a healthy network so the matched-branch code path
	// rarely waits any extra time and the unmatched branch always
	// pads to the same floor.
	constantSendLatency = 750 * time.Millisecond
)

// Mailer is the SPI hook the [Authenticator] calls to deliver the
// OTP code. Implementations MUST treat [Message.Code] as
// plaintext-equivalent material — never log, audit, or persist it.
//
// Send is invoked synchronously from the authenticator. Embedders
// that need queue-based delivery wrap a queue producer behind this
// interface; the only contract is that a non-nil error stops the
// chain (the user is shown a generic failure rather than the verify
// prompt).
type Mailer interface {
	Send(ctx context.Context, msg Message) error
}

// MailerFunc lets a plain function satisfy [Mailer]. Convenient for
// tests and for embedders that wrap an existing transport without
// implementing the full struct.
type MailerFunc func(ctx context.Context, msg Message) error

// Send implements [Mailer].
func (f MailerFunc) Send(ctx context.Context, msg Message) error { return f(ctx, msg) }

// Message is the payload [Authenticator] hands to a [Mailer]. The
// struct is deliberately minimal: localised subject / body templates
// live in the embedder, not in the library, so the OP can stay
// transport-agnostic.
type Message struct {
	// To is the destination address (the subject's bound email
	// claim).
	To string

	// Code is the plaintext 6-digit OTP. It MUST NOT be logged.
	Code string

	// IssuedAt is the wall-clock time the authenticator generated
	// the code.
	IssuedAt time.Time

	// ExpiresAt is the wall-clock time the code stops being
	// acceptable. Mailer implementations include this in the
	// rendered template so users see a countdown matching the
	// SPA's [interaction.EmailOTPVerifyPromptData.ExpiresAt].
	ExpiresAt time.Time

	// Subject is the OP-internal subject identifier. Provided for
	// audit binding only; mailers MUST NOT include it in the
	// rendered email.
	Subject string

	// ClientID is the OAuth client_id of the relying party that
	// initiated the authorize request. Mailers MAY surface it in
	// the rendered template (e.g., "Your code for ${app_name}");
	// the embedder is responsible for resolving the human name.
	ClientID string
}

// Authenticator is the [op.Authenticator] adapter for the email-OTP
// factor. Construct through [NewAuthenticator]; the zero value is
// not usable.
//
// The cross-factor brute-force counter is opt-in through
// [Authenticator.WithLockout]; the zero value here observes only the
// per-record FailedCount.
type Authenticator struct {
	mailer     Mailer
	store      store.EmailOTPStore
	users      store.UserStore
	verifier   *Verifier
	clock      timex.Clock
	codeTTL    time.Duration
	sendPadDur time.Duration
	lockout    *lockout.Counter
	logger     *slog.Logger
}

// Config bundles the dependencies [NewAuthenticator] requires.
type Config struct {
	// Mailer is the delivery hook. Required.
	Mailer Mailer

	// Store is the [store.EmailOTPStore] persisting pending
	// challenges. Required.
	Store store.EmailOTPStore

	// Users is the read-only [store.UserStore] the authenticator
	// reads to resolve the subject's bound email claim. Required.
	Users store.UserStore

	// Clock supplies the wall-clock reading. Nil falls back to
	// [timex.SystemClock].
	Clock timex.Clock

	// CodeTTL is the acceptance window from issuance. Zero falls
	// back to [DefaultCodeTTL].
	CodeTTL time.Duration

	// SendLatencyPad is the minimum wall-clock duration the send
	// step waits before returning, regardless of whether the
	// supplied email matched the subject's bound address. The pad
	// closes the user-enumeration timing channel: the matched
	// branch (which calls the mailer) and the unmatched branch
	// (which skips it) both return after the same floor so an
	// attacker cannot infer registration state from the response
	// time. A zero value falls back to [DefaultSendLatencyPad]; a
	// negative value disables the pad entirely (use only in tests
	// — production deployments MUST keep the pad on).
	SendLatencyPad time.Duration

	// Logger receives a store fault that no error returns; nil discards.
	Logger *slog.Logger
}

// DefaultSendLatencyPad is the production default for
// [Config.SendLatencyPad]. The value is calibrated so the matched
// branch (mailer round-trip) rarely waits any extra time and the
// unmatched branch always pads to the same floor. Embedders that
// observe their MTA/queue is consistently slower MAY raise it.
const DefaultSendLatencyPad = constantSendLatency

// NewAuthenticator constructs an [Authenticator]. Mailer / Store /
// Users are required; missing values surface as a configuration
// error rather than a runtime panic on the first Begin / Continue.
func NewAuthenticator(cfg Config) (*Authenticator, error) {
	if cfg.Mailer == nil {
		return nil, ErrMailerRequired
	}
	if cfg.Store == nil {
		return nil, ErrStoreRequired
	}
	if cfg.Users == nil {
		return nil, ErrUsersRequired
	}
	clock := timex.OrSystem(cfg.Clock)
	ttl := cfg.CodeTTL
	if ttl <= 0 {
		ttl = DefaultCodeTTL
	}
	pad := cfg.SendLatencyPad
	switch {
	case pad < 0:
		pad = 0
	case pad == 0:
		pad = DefaultSendLatencyPad
	}
	return &Authenticator{
		mailer:     cfg.Mailer,
		store:      cfg.Store,
		users:      cfg.Users,
		verifier:   &Verifier{Clock: clock},
		clock:      clock,
		codeTTL:    ttl,
		sendPadDur: pad,
		logger:     panicsafe.Logger(cfg.Logger),
	}, nil
}

// WithLockout returns a copy of a with the supplied [lockout.Counter]
// wired so the authenticator consults the cross-factor brute-force
// counter on every Begin / Continue. A nil counter disables the
// cross-factor gate (the per-record FailedCount continues to apply).
// The receiver is not mutated; the caller MUST use the returned
// pointer.
func (a *Authenticator) WithLockout(c *lockout.Counter) *Authenticator {
	cp := *a
	cp.lockout = c
	return &cp
}

// Type implements [op.Authenticator]. Always returns
// [authn.FactorEmailOTP].
func (*Authenticator) Type() authn.FactorType { return authn.FactorEmailOTP }

// AAL implements [op.Authenticator]. Email OTP contributes AAL2.
func (*Authenticator) AAL() authn.AAL { return authn.AAL2 }

// AMR implements [op.Authenticator]. Maps to RFC 8176 §2 "otp" — the
// transport (email) is not distinguished by the registry.
func (*Authenticator) AMR() string { return "otp" }

// Prompts implements [op.Authenticator]. Both prompt types are
// declared so a [interaction.Driver] can validate its routing table
// at startup.
func (*Authenticator) Prompts() []string {
	return []string{PromptTypeSend, PromptTypeVerify}
}

// Begin implements [op.Authenticator]. It emits the send prompt
// unconditionally; the actual code generation happens on the first
// Continue. Subject is required because email OTP is a 2nd factor
// in v1.0; the orchestrator pre-binds it from the previous factor's
// Result.
func (a *Authenticator) Begin(ctx context.Context, in authn.BeginInput) (interaction.Step, error) {
	if in.Subject == "" {
		return interaction.Step{}, ErrSubjectRequired
	}
	if err := a.lockout.Guard(ctx, in.Subject, lockoutErrs); err != nil {
		return interaction.Step{}, err
	}
	return interaction.Step{Prompt: a.sendPrompt()}, nil
}

// Enrolled implements [authn.EnrollmentProber]: subject exists and has
// an email claim bound.
func (a *Authenticator) Enrolled(ctx context.Context, subject string) (bool, error) {
	user, err := a.findUser(ctx, subject)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("emailotp: load user: %w", err)
	}
	return claimEmail(user) != "", nil
}

// findUser reads the user a code is sent to. The record of another subject is
// a fault: its address must not receive the code, and "not found" reads as "not
// enrolled", which can skip the factor.
func (a *Authenticator) findUser(ctx context.Context, subject string) (*store.User, error) {
	user, err := a.users.FindBySubject(ctx, subject)
	if err != nil {
		return nil, err
	}
	if err := lookup.Verify(user, subject, func(u *store.User) string { return u.Subject }); err != nil {
		return nil, err
	}
	return user, nil
}

// Continue implements [op.Authenticator]. The function dispatches on
// in.Scratch:
//
//   - empty / missing — first submission, expecting an email field.
//     The authenticator looks up the bound user, generates a code,
//     calls the [Mailer], persists the hashed record, and emits the
//     verify prompt with Scratch set so the next call routes to the
//     verify branch.
//   - [scratchVerify] — second submission, expecting a code field.
//     The authenticator reads the persisted record, runs the
//     [Verifier], and emits Result on success or the verify prompt
//     on a recoverable miss.
func (a *Authenticator) Continue(ctx context.Context, in authn.ContinueInput) (interaction.Step, error) {
	if in.Subject == "" {
		return interaction.Step{}, ErrSubjectRequired
	}
	if len(in.Scratch) == 0 {
		if err := a.lockout.Guard(ctx, in.Subject, lockoutErrs); err != nil {
			return interaction.Step{}, err
		}
		return a.handleSend(ctx, in)
	}
	return a.handleVerify(ctx, in)
}

func (a *Authenticator) handleSend(ctx context.Context, in authn.ContinueInput) (interaction.Step, error) {
	start := a.clock.Now()
	step, err := a.handleSendInner(ctx, in, start)
	// The latency pad is applied unconditionally on the success
	// path AND on the [ErrTooManyOutstanding] / [ErrDeliver]
	// (mailer-failure) branches so an attacker cannot pivot between
	// error types to bypass the constant-time response. Hard
	// configuration errors (ErrEmailMissing, ErrEmailNotBound, store
	// outages on the user lookup) do NOT apply the pad: those cannot be
	// triggered by per-request inputs that vary across registered
	// subjects, so the pad would only inflate latency without closing a
	// channel. ErrLocked needs none: it is decided before the typed email
	// is compared, like the unpadded cross-factor refusal in Continue.
	if err == nil || errors.Is(err, ErrTooManyOutstanding) || errors.Is(err, ErrDeliver) {
		// The PadUntil error (context cancellation) is intentionally
		// dropped: the original Continue result is the more useful
		// signal for the SPA, and the wrapping orchestrator already
		// observes ctx.Done() through the next Tick.
		_ = timex.PadUntil(ctx, a.clock, start, a.sendPadDur)
	}
	return step, err
}

// handleSendInner drives the send step's per-record bookkeeping
// without the latency pad; [handleSend] wraps it with the pad so
// the matched / unmatched branches share a single exit point.
func (a *Authenticator) handleSendInner(ctx context.Context, in authn.ContinueInput, now time.Time) (interaction.Step, error) {
	email, ok := in.Submission.Values[EmailFieldName]
	if !ok || email == "" {
		return interaction.Step{}, ErrEmailMissing
	}
	user, err := a.findUser(ctx, in.Subject)
	if err != nil {
		return interaction.Step{}, fmt.Errorf("emailotp: load user: %w", err)
	}
	bound := claimEmail(user)
	if bound == "" {
		return interaction.Step{}, ErrEmailNotBound
	}
	prior, err := a.loadRecord(ctx, in.Subject)
	if err != nil {
		return interaction.Step{}, err
	}
	if rerr := a.checkSendAllowed(prior, now); rerr != nil {
		return interaction.Step{}, rerr
	}
	expiresAt := now.Add(a.codeTTL)
	code, err := generateCode()
	if err != nil {
		return interaction.Step{}, err
	}
	salt, err := generateSalt()
	if err != nil {
		return interaction.Step{}, err
	}
	rec := &store.EmailOTPRecord{
		Subject:   in.Subject,
		CodeSalt:  salt,
		CodeHash:  hashCode(salt, in.Subject, code),
		ExpiresAt: expiresAt,
	}
	carryVerifyCounters(rec, prior)
	advanceSendWindow(rec, prior, now)
	// Retain the record (and its rate-limit / brute-force counters) past
	// the code's ExpiresAt so an attacker pacing to the code TTL cannot
	// reset the resend cap or the lockout progress. See recordRetention.
	rec.RetainUntil = now.Add(recordRetention)
	matched := constantTimeEqualEmails(email, bound)
	if matched {
		rec.SentAt = now
	}
	// Reserve the new challenge before invoking the mailer. A competing
	// resend observes the replacement and loses this CAS, so it cannot send
	// another code using the same stale rate-limit snapshot.
	if err := a.store.CompareAndSwap(ctx, prior, rec); err != nil {
		if errors.Is(err, store.ErrAlreadyConsumed) {
			return interaction.Step{}, ErrTooManyOutstanding
		}
		return interaction.Step{}, fmt.Errorf("emailotp: reserve send: %w", err)
	}
	if matched {
		if err := a.mailer.Send(ctx, Message{
			To:        bound,
			Code:      code,
			IssuedAt:  now,
			ExpiresAt: expiresAt,
			Subject:   in.Subject,
			ClientID:  in.ClientID,
		}); err != nil {
			// Keep the reservation on delivery failure. Compensating it
			// would let a caller repeatedly trigger a failing downstream
			// mailer without consuming the resend budget; the caller can
			// retry after the normal rate-limit interval.
			return interaction.Step{}, fmt.Errorf("%w: %w", ErrDeliver, err)
		}
	}
	return interaction.Step{
		Prompt:  a.verifyPrompt(bound, expiresAt),
		Scratch: scratchVerify,
	}, nil
}

func carryVerifyCounters(rec, prior *store.EmailOTPRecord) {
	if rec == nil || prior == nil {
		return
	}
	// CompareAndSwap requires the exact generation returned by Get. The
	// replacement deliberately carries the prior's state counters but it must
	// carry the opaque version as well; otherwise every resend after the first
	// one is rejected as a stale transition by durable stores.
	rec.Version = prior.Version
	rec.FailedCount = prior.FailedCount
	rec.FirstFailureAt = prior.FirstFailureAt
	rec.LockedUntil = prior.LockedUntil
}

// loadRecord returns the persisted record for subject (if any),
// translating [store.ErrNotFound] to a nil record so callers can
// branch on nilness without unwrapping. Any other error is wrapped
// so a transient backend failure stops the chain instead of silently
// letting the rate-limit gate slip. A record of another subject fails
// closed: its code hash verifies under its own Subject.
func (a *Authenticator) loadRecord(ctx context.Context, subject string) (*store.EmailOTPRecord, error) {
	rec, err := a.store.Get(ctx, subject)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil //nolint:nilnil // documented "no record" signal
		}
		return nil, fmt.Errorf("emailotp: load record: %w", err)
	}
	if err := lookup.Verify(rec, subject, func(r *store.EmailOTPRecord) string { return r.Subject }); err != nil {
		return nil, fmt.Errorf("emailotp: load record: %w", err)
	}
	return rec, nil
}

// checkSendAllowed refuses a send with [ErrLocked] while the record's
// brute-force lock is in force, since a code mailed under it could never
// be redeemed, and then enforces the per-subject resend rate limit. The
// two rate gates are:
//
//  1. Minimum interval between consecutive sends:
//     [resendMinInterval]. Defends against an attacker who triggers
//     a flood of resends to race the verify path.
//  2. Rolling-window cap: at most [resendWindowCap] sends within
//     [resendWindow]. Defends against SMTP cost amplification and
//     spam vectors.
//
// A nil prior record (first send for the subject) passes every gate
// trivially. Both rate gates surface as [ErrTooManyOutstanding] so the
// SPA renders a single error message; it is a terminal factor abort
// (400), not a re-prompt.
func (a *Authenticator) checkSendAllowed(prior *store.EmailOTPRecord, now time.Time) error {
	if prior == nil {
		return nil
	}
	if prior.LockedUntil.After(now) {
		return ErrLocked
	}
	// LastSendAttemptAt counts every attempt — matched OR
	// unmatched — so an attacker cannot bypass the gate by spamming
	// wrong addresses (which leave SentAt zero).
	if !prior.LastSendAttemptAt.IsZero() && now.Sub(prior.LastSendAttemptAt) < resendMinInterval {
		return ErrTooManyOutstanding
	}
	// A SendCount that already meets the cap blocks the next send
	// until the window rolls over. A zero / stale anchor (older than
	// resendWindow) does NOT block: advanceSendWindow will reset the
	// counter at persist time so the new send starts a fresh window.
	if !prior.SendWindowStart.IsZero() && now.Sub(prior.SendWindowStart) < resendWindow && prior.SendCount >= resendWindowCap {
		return ErrTooManyOutstanding
	}
	return nil
}

// advanceSendWindow stamps the send-rate bookkeeping fields on rec
// from prior. The function is the single place where SendCount /
// SendWindowStart roll over: rolling window expiry resets the anchor,
// every other branch increments the counter so the cap reflects every
// send (including the unmatched-email branch that skips the mailer).
// LastSendAttemptAt is stamped with now unconditionally so the per-
// subject minimum-interval gate sees a fresh value even when the
// matched-email guard left SentAt at zero.
func advanceSendWindow(rec, prior *store.EmailOTPRecord, now time.Time) {
	rec.LastSendAttemptAt = now
	if prior == nil || prior.SendWindowStart.IsZero() || now.Sub(prior.SendWindowStart) >= resendWindow {
		rec.SendWindowStart = now
		rec.SendCount = 1
		return
	}
	rec.SendWindowStart = prior.SendWindowStart
	rec.SendCount = prior.SendCount + 1
}

//nolint:gocognit,cyclop // verify path enumerates lockout / rate-limit / replay branches in flat shape; refactor would obscure spec mapping.
func (a *Authenticator) handleVerify(ctx context.Context, in authn.ContinueInput) (interaction.Step, error) {
	code, ok := in.Submission.Values[CodeFieldName]
	if !ok || code == "" {
		return interaction.Step{}, ErrCodeMissing
	}
	attempt, err := a.lockout.Admit(ctx, in.Subject, lockoutErrs)
	if err != nil {
		return interaction.Step{}, err
	}
	defer attempt.Cancel(ctx)
	var wrong bool
	for retries := 0; ; retries++ {
		if retries == authn.MaxPersistRetries {
			// Every write lost to a concurrent guess, so the record holds
			// no trace of this one; it still counts here.
			if lerr := attempt.Wrong(ctx, lockoutErrs); lerr != nil {
				return interaction.Step{}, lerr
			}
			return interaction.Step{}, ErrRetry
		}
		rec, err := a.loadRecord(ctx, in.Subject)
		if err != nil {
			return interaction.Step{}, err
		}
		if rec == nil {
			if wrong {
				attempt.Fail(ctx)
			}
			return interaction.Step{}, ErrExpired
		}
		previous := cloneRecord(rec)
		res, verr := a.verifier.Verify(ctx, rec, code)
		retry, perr := a.persistFailure(ctx, previous, res)
		if perr != nil {
			return interaction.Step{}, perr
		}
		if retry {
			wrong = true
			continue
		}
		switch {
		case verr == nil:
			if lerr := attempt.Verdict(ctx, lockoutErrs); lerr != nil {
				return interaction.Step{}, lerr
			}
			// Single-use semantics: the verifier has stamped ConsumedAt
			// on the record and Consume persists it atomically. A lost
			// Consume re-verifies against the winning write: a concurrent
			// wrong guess leaves the code valid, while a concurrent
			// redemption leaves the record consumed and the next pass
			// rejects this request rather than issuing a second Result.
			if perr := a.store.Consume(ctx, res.Record); perr != nil {
				if errors.Is(perr, store.ErrAlreadyConsumed) {
					continue
				}
				return interaction.Step{}, fmt.Errorf("emailotp: consume record: %w", perr)
			}
			if rerr := attempt.Spent(ctx, lockoutErrs); rerr != nil {
				return interaction.Step{}, rerr
			}
			return interaction.Step{Result: &interaction.Result{Subject: in.Subject, AuthTime: in.AuthTime}}, nil
		case errors.Is(verr, ErrWrongCode):
			if lerr := attempt.Wrong(ctx, lockoutErrs); lerr != nil {
				return interaction.Step{}, lerr
			}
			// Recoverable wrong guess: surface ErrRetry so the orchestrator
			// records the failure and advances the brute-force counter. The
			// failure-incremented record is already persisted above. Return
			// the verify prompt alongside ErrRetry so the orchestrator
			// re-shows the code-entry screen with the delivered code still
			// valid, rather than restarting the factor at the send screen —
			// a restart would discard a usable code and burn the resend
			// budget (a handful of typos would trip the resend cap and abort
			// the chain, leaving the per-record verify budget unreachable).
			return a.retryVerifyStep(ctx, in.Subject, rec.ExpiresAt), ErrRetry
		case errors.Is(verr, ErrConsumed):
			// The SPA sees a generic expiry; the orchestrator records a
			// rejected credential. Only a code an earlier pass judged
			// wrong is counted.
			if wrong {
				attempt.Fail(ctx)
			}
			return interaction.Step{}, errReplayed
		default:
			// Locked / expired / reset-required flow through so the
			// orchestrator can dispatch. A reset-required is a wrong guess,
			// as is a code an earlier pass judged wrong.
			if wrong || errors.Is(verr, ErrResetRequired) {
				attempt.Fail(ctx)
			}
			if wrong && errors.Is(verr, ErrLocked) {
				verr = errLockEngaged
			}
			return interaction.Step{}, verr
		}
	}
}

// persistFailure writes back the verifier's counter changes. Locked, expired,
// consumed and success verdicts leave the record untouched here (success goes
// through Consume). retry reports a lost race the caller resolves by
// re-reading and re-verifying against the winning state.
func (a *Authenticator) persistFailure(ctx context.Context, previous *store.EmailOTPRecord, res *Result) (retry bool, err error) {
	if res == nil || res.Record == nil || res.Outcome == OutcomeLocked || res.Outcome == OutcomeExpired ||
		res.Outcome == OutcomeConsumed || res.Outcome == OutcomeSuccess {
		return false, nil
	}
	// Re-stamp RetainUntil so a failed attempt extends the record's retention.
	res.Record.RetainUntil = a.clock.Now().Add(recordRetention)
	if perr := a.store.CompareAndSwap(ctx, previous, res.Record); perr != nil {
		if errors.Is(perr, store.ErrAlreadyConsumed) {
			return true, nil
		}
		return false, fmt.Errorf("emailotp: persist record: %w", perr)
	}
	return false, nil
}

func cloneRecord(r *store.EmailOTPRecord) *store.EmailOTPRecord {
	if r == nil {
		return nil
	}
	out := *r
	out.CodeSalt = slices.Clone(r.CodeSalt)
	out.CodeHash = slices.Clone(r.CodeHash)
	return &out
}

// retryVerifyStep builds the verify-prompt re-emission the orchestrator
// re-shows on a recoverable wrong-code guess. It re-resolves the bound
// email to keep the [interaction.EmailOTPVerifyPromptData.MaskedEmail]
// identical to the first render. A store failure or an unbound address
// degrades to a bare [interaction.Step]: the orchestrator then falls
// back to restarting the factor rather than turning a wrong guess into a
// chain-fatal error, and the log names the failure. The returned Step carries
// [scratchVerify] so the orchestrator preserves the verify sub-step across the
// retry.
func (a *Authenticator) retryVerifyStep(ctx context.Context, subject string, expiresAt time.Time) interaction.Step {
	user, err := a.findUser(ctx, subject)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) && !endpointsupport.CallerLeft(ctx, err) {
			a.logger.ErrorContext(ctx, "email OTP factor: user could not be read after a wrong code; the factor starts over",
				slog.String("subject", subject), slog.Any("error", err))
		}
		return interaction.Step{}
	}
	bound := claimEmail(user)
	if bound == "" {
		return interaction.Step{}
	}
	return interaction.Step{Prompt: a.verifyPrompt(bound, expiresAt), Scratch: scratchVerify}
}

func (a *Authenticator) sendPrompt() *interaction.Prompt {
	return &interaction.Prompt{
		Type: PromptTypeSend,
		Data: interaction.EmailOTPSendPromptData{},
		Inputs: []interaction.FieldSpec{{
			Name:     EmailFieldName,
			Kind:     interaction.FieldEmail,
			Label:    "auth.email_otp.email",
			Required: true,
			MaxLen:   emailMaxLen,
		}},
	}
}

func (a *Authenticator) verifyPrompt(boundEmail string, expiresAt time.Time) *interaction.Prompt {
	return &interaction.Prompt{
		Type: PromptTypeVerify,
		Data: interaction.EmailOTPVerifyPromptData{
			MaskedEmail: maskEmail(boundEmail),
			ExpiresAt:   expiresAt,
		},
		Inputs: []interaction.FieldSpec{{
			Name:     CodeFieldName,
			Kind:     interaction.FieldOTPCode,
			Label:    "auth.email_otp.code",
			Required: true,
			MinLen:   codeLen,
			MaxLen:   codeLen,
		}},
	}
}

// claimEmail extracts the "email" claim from a [store.User]. The
// helper tolerates a nil user pointer (returns "") so callers can
// short-circuit without an extra nil-check.
func claimEmail(u *store.User) string {
	if u == nil {
		return ""
	}
	v, _ := u.Claims["email"].(string)
	return v
}

// Compile-time confirmation that *Authenticator satisfies the
// public interface. The receiver is a pointer because the mailer /
// store / users fields are reference-typed.
var (
	_ authn.Authenticator    = (*Authenticator)(nil)
	_ authn.EnrollmentProber = (*Authenticator)(nil)
)

var _ authn.StepResumer = (*Authenticator)(nil)

// Resume implements [authn.StepResumer]: while the delivered code is still
// redeemable it re-shows the verify prompt, without sending mail or
// writing the record. Otherwise there is nothing to resume.
func (a *Authenticator) Resume(ctx context.Context, in authn.BeginInput, scratch []byte) (interaction.Step, error) {
	if in.Subject == "" {
		return interaction.Step{}, ErrSubjectRequired
	}
	if err := a.lockout.Guard(ctx, in.Subject, lockoutErrs); err != nil {
		return interaction.Step{}, err
	}
	if !slices.Equal(scratch, scratchVerify) {
		return interaction.Step{}, nil
	}
	rec, err := a.loadRecord(ctx, in.Subject)
	if err != nil {
		return interaction.Step{}, err
	}
	now := a.clock.Now()
	if rec == nil || !rec.ConsumedAt.IsZero() || rec.LockedUntil.After(now) || codeExpired(rec, now) {
		return interaction.Step{}, nil
	}
	return a.retryVerifyStep(ctx, in.Subject, rec.ExpiresAt), nil
}
