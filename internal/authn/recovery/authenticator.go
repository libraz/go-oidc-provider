package recovery

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// PromptType is the [interaction.Prompt.Type] the adapter emits. The
// value is fixed; SPAs dispatch on it to pick the recovery-code screen.
const PromptType = "auth.recovery_code"

// CodeFieldName is the [interaction.FieldSpec.Name] the adapter expects in
// [interaction.FormSubmission.Values]. Exported so SPA documentation can
// reference the canonical key without a stringly-typed copy.
const CodeFieldName = "code"

// codeMaxLen / codeMinLen are the byte-length bounds the adapter
// applies on the input. The plaintext format is XXXXX-XXXXX (11 bytes
// including the hyphen); we accept the no-hyphen short form as a
// usability concession (the hash check normalises). 32 bytes is well
// above any plausible code length and bounds the input against the
// orchestrator's per-field cap.
const (
	codeMinLen = 10
	codeMaxLen = 32
)

// ErrSubjectRequired is returned by [Authenticator.Begin] /
// [Authenticator.Continue] when the orchestrator passes an empty
// subject. Recovery codes are always a substitute factor: the chain
// is mis-wired if it reaches the adapter without a subject bound.
var ErrSubjectRequired = errors.New("recovery: subject is required")

// ErrCodeMissing is returned by [Authenticator.Continue] when the
// submission omits the code field. The orchestrator's [interaction.FieldSpec]
// validation should already have caught this; the adapter re-checks
// at the trust boundary.
var ErrCodeMissing = fmt.Errorf("recovery: code field is missing: %w", authn.ErrFactorAbort)

// ErrLocked is returned when the shared cross-factor brute-force gate
// is locked for the subject. It wraps [authn.ErrFactorLocked] (itself an
// [authn.ErrFactorAbort]) so the orchestrator reports the attempt to the
// observer feed as a lockout rather than as an unclassified abort.
var ErrLocked = fmt.Errorf("recovery: factor is locked: %w", authn.ErrFactorLocked)

// errLockEngaged is [ErrLocked] for the wrong guess that engaged the
// lock: the code was evaluated and refused, so it also wraps
// [authn.ErrCredentialRejected].
var errLockEngaged = fmt.Errorf("%w: %w", ErrLocked, authn.ErrCredentialRejected)

// ErrResetRequired is returned when the shared cross-factor counter
// crosses the long threshold and the user must reset/recover factors.
// It always follows a counted wrong guess, so it also wraps
// [authn.ErrCredentialRejected].
var ErrResetRequired = fmt.Errorf("recovery: factor reset required: %w: %w", authn.ErrFactorAbort, authn.ErrCredentialRejected)

// lockoutErrs maps the cross-factor counter's verdicts onto this
// package's sentinels.
//
//nolint:gochecknoglobals // immutable sentinel mapping.
var lockoutErrs = lockout.FactorErrors{
	Name:          "recovery",
	Locked:        ErrLocked,
	ResetRequired: ErrResetRequired,
	LockEngaged:   errLockEngaged,
}

// ErrRetry is returned by [Authenticator.Continue] on a recoverable
// wrong-code submission. It wraps [authn.ErrFactorRetry] so the
// orchestrator observes the failure through the
// [authn.LoginAttemptObserver] feed, advances the shared brute-force
// counter, and re-emits the prompt — the same path the password factor
// takes on a wrong guess. Returning a nil-error re-prompt here instead
// would leave recovery-code guesses invisible to SIEM and the captcha
// step-up gate.
var ErrRetry = fmt.Errorf("recovery: invalid code: %w", authn.ErrFactorRetry)

// Authenticator is the [op.Authenticator] adapter for the single-use
// recovery-code factor. It binds a [Verifier] (the primitive that
// hashes / matches / consumes codes) to a [store.RecoveryStore] (the
// persisted batch) so the orchestrator can drive the factor without
// knowing about either.
// Construct through [NewAuthenticator]; the zero value is not usable.
type Authenticator struct {
	verifier *Verifier
	store    store.RecoveryStore
	lockout  *lockout.Counter
}

// ErrVerifierRequired / ErrStoreRequired are returned by
// [NewAuthenticator] when one of its arguments is nil. Surfacing the
// configuration error at construction is preferred to a runtime panic
// on the first Begin / Continue.
var (
	ErrVerifierRequired = errors.New("recovery: verifier is required")
	ErrStoreRequired    = errors.New("recovery: store is required")
)

// NewAuthenticator constructs an [Authenticator]. Both arguments are
// required; the function returns an error rather than panicking on a
// nil dependency so callers can surface the misconfiguration through
// their normal startup error path.
func NewAuthenticator(verifier *Verifier, recoveryStore store.RecoveryStore) (*Authenticator, error) {
	if verifier == nil {
		return nil, ErrVerifierRequired
	}
	if recoveryStore == nil {
		return nil, ErrStoreRequired
	}
	return &Authenticator{verifier: verifier, store: recoveryStore}, nil
}

// WithLockout returns a copy of a with the supplied cross-factor
// brute-force counter. A nil counter leaves the authenticator unchanged.
func (a *Authenticator) WithLockout(c *lockout.Counter) *Authenticator {
	cp := *a
	cp.lockout = c
	return &cp
}

// Type implements [authn.Authenticator]. Always returns
// [authn.FactorRecoveryCode].
func (*Authenticator) Type() authn.FactorType { return authn.FactorRecoveryCode }

// AAL implements [authn.Authenticator]. Recovery codes are a substitute
// for AAL2 — the primary MFA factor the user lost.
func (*Authenticator) AAL() authn.AAL { return authn.AAL2 }

// AMR implements [authn.Authenticator]. Recovery codes map to RFC 8176
// §2 "otp" (single-use shared-secret-derived code).
func (*Authenticator) AMR() string { return "otp" }

// Prompts implements [authn.Authenticator]. The adapter emits a single
// prompt type; the slice is read-only by contract.
func (*Authenticator) Prompts() []string { return []string{PromptType} }

// Begin implements [authn.Authenticator]. It reads the persisted batch
// to confirm the subject has one, reads the shared brute-force budget to
// surface [interaction.RecoveryCodePromptData.AttemptsRemaining], and
// emits the [PromptType] prompt. Begin surfaces [authn.ErrFactorNotEnrolled]
// when the user has no batch generated so the orchestrator can stop the
// chain rather than silently rolling over to the next factor.
func (a *Authenticator) Begin(ctx context.Context, in authn.BeginInput) (interaction.Step, error) {
	if in.Subject == "" {
		return interaction.Step{}, ErrSubjectRequired
	}
	shared, err := a.lockout.Status(ctx, in.Subject)
	if err != nil {
		return interaction.Step{}, fmt.Errorf("recovery: lockout guard: %w", err)
	}
	if shared.Locked {
		return interaction.Step{}, ErrLocked
	}
	batch, err := a.loadBatch(ctx, in.Subject)
	if err != nil {
		return interaction.Step{}, err
	}
	if batch == nil {
		return interaction.Step{}, authn.ErrFactorNotEnrolled
	}
	// Without the cross-factor counter nothing locks this factor, so no
	// count is known and zero is reported.
	remaining := 0
	if a.lockout != nil {
		remaining = shared.Remaining
	}
	return interaction.Step{Prompt: a.prompt(remaining)}, nil
}

// Enrolled implements [authn.EnrollmentProber]: subject has a batch
// with at least one unused code.
func (a *Authenticator) Enrolled(ctx context.Context, subject string) (bool, error) {
	batch, err := a.loadBatch(ctx, subject)
	if err != nil || batch == nil {
		return false, err
	}
	return slices.ContainsFunc(batch.Codes, func(c store.RecoveryCode) bool { return c.ConsumedAt.IsZero() }), nil
}

// errSubjectMismatch reports a store that answered Get with another
// subject's batch. It is a store fault, not a judgement on the code.
var errSubjectMismatch = errors.New("recovery: store returned batch for a different subject")

// loadBatch reads subject's batch. It returns nil without an error when
// there is none, and fails closed on a batch that belongs to another
// subject: the slot hashes are not bound to one.
func (a *Authenticator) loadBatch(ctx context.Context, subject string) (*store.RecoveryBatch, error) {
	batch, err := a.store.Get(ctx, subject)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil //nolint:nilnil // an absent batch is a valid state.
		}
		return nil, fmt.Errorf("recovery: load batch: %w", err)
	}
	if batch != nil && batch.Subject != subject {
		return nil, errSubjectMismatch
	}
	return batch, nil
}

// Continue implements [authn.Authenticator]. It loads the batch,
// verifies the submitted code through the [Verifier], persists the
// mutated batch on success, and returns the matching [interaction.Step]:
//   - On [OutcomeSuccess]: [interaction.Step.Result] is populated with the
//     bound subject and the orchestrator's
//     [authn.ContinueInput.AuthTime]. The persisted batch carries the
//     stamped ConsumedAt on the matched slot.
//   - On [OutcomeInvalid]: the chain re-issues the prompt through Begin
//     with [interaction.RecoveryCodePromptData.AttemptsRemaining]
//     decremented by the failure just recorded.
//   - On [OutcomeAllConsumed] / [OutcomeNoCodes]: the matching error
//     is returned so the orchestrator stops the chain.
func (a *Authenticator) Continue(ctx context.Context, in authn.ContinueInput) (interaction.Step, error) { //nolint:gocognit // Recovery-code verification branches mirror the factor state machine.
	if in.Subject == "" {
		return interaction.Step{}, ErrSubjectRequired
	}
	code, ok := in.Submission.Values[CodeFieldName]
	if !ok || code == "" {
		return interaction.Step{}, ErrCodeMissing
	}
	attempt, err := a.lockout.Admit(ctx, in.Subject, lockoutErrs)
	if err != nil {
		return interaction.Step{}, err
	}
	defer attempt.Cancel(ctx)
	batch, err := a.loadBatch(ctx, in.Subject)
	if err != nil {
		return interaction.Step{}, err
	}
	if batch == nil {
		return interaction.Step{}, authn.ErrFactorNotEnrolled
	}

	res, verr := a.verifier.Verify(ctx, batch, code)
	switch {
	case verr == nil:
		if lerr := attempt.Verdict(ctx, lockoutErrs); lerr != nil {
			return interaction.Step{}, lerr
		}
		if perr := a.store.Consume(ctx, res.Batch, res.Index); perr != nil {
			if errors.Is(perr, store.ErrAlreadyConsumed) {
				// A concurrent request already consumed this slot (a
				// replay lost the CAS). Surface ErrRetry rather than a
				// silent nil re-prompt so the orchestrator emits the
				// LoginAttempt observer event and advances the counter —
				// the sibling email-OTP factor is non-silent in the same
				// case, and a swallowed replay is an audit blind spot.
				return interaction.Step{}, ErrRetry
			}
			return interaction.Step{}, fmt.Errorf("recovery: consume batch: %w", perr)
		}
		if rerr := attempt.Spent(ctx, lockoutErrs); rerr != nil {
			return interaction.Step{}, rerr
		}
		return interaction.Step{Result: &interaction.Result{Subject: in.Subject, AuthTime: in.AuthTime}}, nil
	case errors.Is(verr, ErrCodeInvalid):
		if lerr := attempt.Wrong(ctx, lockoutErrs); lerr != nil {
			return interaction.Step{}, lerr
		}
		// Recoverable wrong guess: surface ErrRetry so the orchestrator
		// records the failure and advances the brute-force counter, then
		// re-issues the prompt via Begin.
		return interaction.Step{}, ErrRetry
	default:
		// ErrAllConsumed / ErrNoCodes / hash-format failures flow
		// through verbatim so the orchestrator can dispatch to the
		// out-of-band recovery branch.
		return interaction.Step{}, verr
	}
}

// prompt builds the [interaction.Prompt] the adapter emits on Begin. A
// wrong guess surfaces [ErrRetry] instead of a prompt, and the
// orchestrator re-issues this one through Begin, so the shape the SPA
// sees is built here on every path.
//
// remaining is the shared brute-force budget, not the number of
// unconsumed slots. The field carries one doc comment across the sibling
// PromptData types, so it has to carry one quantity: the slot count would
// mean something different here than it does on the TOTP prompt, and it
// would additionally disclose how many recovery codes an account has left
// to whoever cleared the first factor.
func (*Authenticator) prompt(remaining int) *interaction.Prompt {
	return &interaction.Prompt{
		Type: PromptType,
		Data: interaction.RecoveryCodePromptData{AttemptsRemaining: remaining},
		Inputs: []interaction.FieldSpec{{
			Name:     CodeFieldName,
			Kind:     interaction.FieldText,
			Label:    "auth.recovery_code.code",
			Required: true,
			MinLen:   codeMinLen,
			MaxLen:   codeMaxLen,
		}},
	}
}

// Compile-time confirmation that *Authenticator satisfies the public
// interface.
var (
	_ authn.Authenticator    = (*Authenticator)(nil)
	_ authn.EnrollmentProber = (*Authenticator)(nil)
)
