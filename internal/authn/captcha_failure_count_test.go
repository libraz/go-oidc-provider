package authn_test

import (
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// guessablePassword accepts only "correct"; anything else is a retry.
func guessablePassword() *stubAuthenticator {
	pw := successAuth(op.FactorPassword, op.AAL1, "pwd", "user-1")
	pw.continueFn = func(_ context.Context, in op.ContinueInput) (interaction.Step, error) {
		if in.Submission.Values["password"] == "correct" {
			return interaction.Step{Result: &interaction.Result{Subject: "user-1", AuthTime: fakeNow()}}, nil
		}
		return interaction.Step{}, retryError(op.FactorPassword)
	}
	return pw
}

// captchaCountChain drives one chain and checks the prompt each
// submission is answered with.
type captchaCountChain struct {
	o      *authn.Orchestrator
	st     authn.State
	prompt *interaction.Prompt
}

func newCaptchaCountChain(t *testing.T, flow *authn.CompiledLoginFlow) *captchaCountChain {
	t.Helper()
	o, err := authn.New(authn.Config{LoginFlow: flow, StateRefSigner: newSigner(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	st, step, err := o.Tick(context.Background(), initialState(), authn.Input{Now: fakeNow()})
	if err != nil || step.Prompt == nil {
		t.Fatalf("first Tick = %+v, %v; want a prompt", step, err)
	}
	return &captchaCountChain{o: o, st: st, prompt: step.Prompt}
}

func (c *captchaCountChain) submit(t *testing.T, field, value, wantPrompt string) {
	t.Helper()
	st, step, err := submitValues(c.o, c.st, c.prompt, map[string]string{field: value})
	if err != nil {
		t.Fatalf("submit %s=%s: %v", field, value, err)
	}
	if step.Prompt == nil || step.Prompt.Type != wantPrompt {
		t.Fatalf("submit %s=%s answered %+v, want the %s prompt", field, value, step, wantPrompt)
	}
	c.st, c.prompt = st, step.Prompt
}

func acceptingCaptcha() *stubCaptcha {
	return &stubCaptcha{verify: func(context.Context, op.CaptchaInput) error { return nil }}
}

// TestCaptcha_SolvedDoesNotDischargeFactorStepUp pins that a solved
// captcha leaves the attempt's failure count standing: the factor step-up
// due after three failures is still demanded once the password is right.
func TestCaptcha_SolvedDoesNotDischargeFactorStepUp(t *testing.T) {
	t.Parallel()

	c := newCaptchaCountChain(t, captchaFlow(t, guessablePassword(), acceptingCaptcha(), authn.LoginFlowRule{
		When: func(lc authn.LoginFlowContext) bool { return lc.FailedAttempts >= 3 },
		Then: authn.LoginFlowStep{Kind: "totp", Authenticator: successAuth(op.FactorTOTP, op.AAL2, "otp", "user-1")},
	}))
	c.submit(t, "password", "wrong", "auth.password")
	c.submit(t, "password", "wrong", "auth.password")
	c.submit(t, "password", "wrong", "captcha")
	c.submit(t, authn.CaptchaTokenField, "ok", "auth.password")
	c.submit(t, "password", "correct", "auth.totp")
}

// TestCaptcha_RedemandedByFailuresSinceSolve pins that the captcha rule
// counts from the last solve while the attempt's own count keeps growing.
func TestCaptcha_RedemandedByFailuresSinceSolve(t *testing.T) {
	t.Parallel()

	c := newCaptchaCountChain(t, captchaFlow(t, guessablePassword(), acceptingCaptcha()))
	for range 2 {
		c.submit(t, "password", "wrong", "auth.password")
		c.submit(t, "password", "wrong", "auth.password")
		c.submit(t, "password", "wrong", "captcha")
		c.submit(t, authn.CaptchaTokenField, "ok", "auth.password")
	}
	if c.st.LastFailures != 6 || c.st.FailuresSinceCaptcha != 0 {
		t.Errorf("LastFailures/FailuresSinceCaptcha = %d/%d, want 6/0", c.st.LastFailures, c.st.FailuresSinceCaptcha)
	}
}

// TestCaptcha_InPlaceRetryCountsSinceSolve pins that the wrong-code retry
// shortcut reads the same count as the rule pass: one miss after a solve
// re-shows the verify screen rather than the captcha.
func TestCaptcha_InPlaceRetryCountsSinceSolve(t *testing.T) {
	t.Parallel()

	flow, err := authn.CompileLoginFlow(authn.LoginFlowSpec{
		Primary: passwordStep(),
		Rules: []authn.LoginFlowRule{
			captchaRule(2, acceptingCaptcha()),
			alwaysRule(authn.LoginFlowStep{Kind: "email_otp", Authenticator: multiStepFactorStub()}),
		},
	})
	if err != nil {
		t.Fatalf("CompileLoginFlow: %v", err)
	}
	const send, verify = "auth.email_otp.send", "auth.email_otp.verify"
	c := newCaptchaCountChain(t, flow)
	c.submit(t, "password", "x", send)
	c.submit(t, "email", "a@b.c", verify)
	c.submit(t, "code", "000000", verify)
	c.submit(t, "code", "000000", "captcha")
	c.submit(t, authn.CaptchaTokenField, "ok", send)
	c.submit(t, "email", "a@b.c", verify)
	c.submit(t, "code", "000000", verify)
	c.submit(t, "code", "000000", "captcha")
}

// TestCaptcha_DeciderSeesWholeAttemptCount pins that the Decider reads the
// attempt's count, not the count since the last solved captcha.
func TestCaptcha_DeciderSeesWholeAttemptCount(t *testing.T) {
	t.Parallel()

	var seen int
	flow, err := authn.CompileLoginFlow(authn.LoginFlowSpec{
		Primary: authn.LoginFlowStep{Kind: "password", Authenticator: guessablePassword()},
		Rules: []authn.LoginFlowRule{
			captchaRule(1, acceptingCaptcha()),
			alwaysRule(factorStep("totp", op.FactorTOTP, "otp")),
		},
		Decider: &stubLoginFlowDecider{decide: func(_ context.Context, lc authn.LoginFlowContext) authn.LoginFlowDecision {
			seen = lc.FailedAttempts
			return authn.LoginFlowPass{}
		}},
	})
	if err != nil {
		t.Fatalf("CompileLoginFlow: %v", err)
	}
	c := newCaptchaCountChain(t, flow)
	c.submit(t, "password", "wrong", "captcha")
	c.submit(t, authn.CaptchaTokenField, "ok", "auth.password")
	c.submit(t, "password", "correct", "auth.totp")
	if seen != 1 {
		t.Errorf("Decider saw FailedAttempts = %d, want 1", seen)
	}
}
