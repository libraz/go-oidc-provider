package authn

import (
	"context"
	"fmt"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// Terminal errors of a lockout-wrapped step's Continue. Both follow an
// evaluated wrong guess, so they carry [ErrCredentialRejected].
var (
	errLockoutEngaged       = fmt.Errorf("authn: factor locked: %w: %w", ErrFactorLocked, ErrCredentialRejected)
	errLockoutResetRequired = fmt.Errorf("authn: factor reset required: %w: %w", ErrFactorAbort, ErrCredentialRejected)
)

// stepLockoutErrs maps the cross-factor counter's verdicts onto this
// package's sentinels.
//
//nolint:gochecknoglobals // immutable sentinel mapping.
var stepLockoutErrs = lockout.FactorErrors{
	Name:          "authn",
	Locked:        ErrFactorLocked,
	ResetRequired: errLockoutResetRequired,
	LockEngaged:   errLockoutEngaged,
}

// WithLockoutCounter returns auth gated by the cross-factor brute-force
// counter c, the way the built-in second factors gate themselves: a
// locked subject is refused with [ErrFactorLocked] before Begin and
// Continue run, a Continue that reports [ErrFactorRetry] counts one
// failure (a retry carrying a re-prompt included), and a Continue that
// completes resets the count, or is refused with [ErrFactorLocked] when a
// lock engaged while it ran, even if auth has spent the credential by
// then. The optional [EnrollmentProber] and [UserVerificationReporter] of
// auth stay visible on the result, and a [StepResumer] is reached through
// the same gate. A nil c returns auth unchanged.
func WithLockoutCounter(auth Authenticator, c *lockout.Counter) Authenticator { //nolint:ireturn,nolintlint // the wrapper's shape depends on which optional interfaces auth implements.
	if c == nil {
		return auth
	}
	base := &lockoutStep{Authenticator: auth, counter: c}
	prober, isProber := auth.(EnrollmentProber)
	reporter, isReporter := auth.(UserVerificationReporter)
	switch {
	case isProber && isReporter:
		return struct {
			*lockoutStep
			EnrollmentProber
			UserVerificationReporter
		}{base, prober, reporter}
	case isProber:
		return struct {
			*lockoutStep
			EnrollmentProber
		}{base, prober}
	case isReporter:
		return struct {
			*lockoutStep
			UserVerificationReporter
		}{base, reporter}
	default:
		return base
	}
}

// lockoutStep is the [WithLockoutCounter] wrapper. Type, AAL, AMR and
// Prompts pass through to the wrapped authenticator.
type lockoutStep struct {
	Authenticator
	counter *lockout.Counter
}

// Begin implements [Authenticator].
func (s *lockoutStep) Begin(ctx context.Context, in BeginInput) (interaction.Step, error) {
	if err := s.counter.Guard(ctx, in.Subject, stepLockoutErrs); err != nil {
		return interaction.Step{}, err
	}
	return s.Authenticator.Begin(ctx, in)
}

// Resume implements [StepResumer] for every wrapped authenticator; one
// that is not a StepResumer has nothing to resume.
func (s *lockoutStep) Resume(ctx context.Context, in BeginInput, scratch []byte) (interaction.Step, error) {
	resumer, ok := s.Authenticator.(StepResumer)
	if !ok {
		return interaction.Step{}, nil
	}
	if err := s.counter.Guard(ctx, in.Subject, stepLockoutErrs); err != nil {
		return interaction.Step{}, err
	}
	return resumer.Resume(ctx, in, scratch)
}

// Continue implements [Authenticator].
func (s *lockoutStep) Continue(ctx context.Context, in ContinueInput) (interaction.Step, error) {
	attempt, err := s.counter.Admit(ctx, in.Subject, stepLockoutErrs)
	if err != nil {
		return interaction.Step{}, err
	}
	defer attempt.Cancel(ctx)
	step, err := s.Authenticator.Continue(ctx, in)
	if lerr := settleLockout(ctx, attempt, err == nil && step.Result != nil, err); lerr != nil {
		return interaction.Step{}, lerr
	}
	return step, err
}

// settleLockout settles attempt with one factor outcome: a completion
// clears the count, an [ErrFactorRetry] stays counted, and anything else is
// left for the caller's Cancel. It returns the terminal error that replaces
// the factor's own outcome when a completion meets a lock in force or the
// counted failure engaged one, or a counter error.
func settleLockout(ctx context.Context, attempt *lockout.Attempt, completed bool, err error) error {
	switch {
	case completed:
		return attempt.Accept(ctx, stepLockoutErrs)
	case err != nil && classifyFactorError(err) == credentialRejected:
		return attempt.Wrong(ctx, stepLockoutErrs)
	}
	return nil
}
