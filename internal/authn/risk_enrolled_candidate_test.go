package authn_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// neverRule declares a step only something other than its rule can run.
func neverRule(then authn.LoginFlowStep) authn.LoginFlowRule {
	return authn.LoginFlowRule{When: func(authn.LoginFlowContext) bool { return false }, Then: then}
}

// riskStepUp runs a password primary under an assessor demanding a passkey
// or a TOTP, in that order, and returns the answer to the password.
func riskStepUp(t *testing.T, rules ...authn.LoginFlowRule) (*authn.Orchestrator, *recordingAuditEmitter, authn.State, interaction.Step, error) {
	t.Helper()
	flow, err := authn.CompileLoginFlow(authn.LoginFlowSpec{
		Primary: passwordStep(),
		Rules:   rules,
		Risk:    requireFactors(op.FactorPasskey, op.FactorTOTP),
	})
	if err != nil {
		t.Fatalf("CompileLoginFlow: %v", err)
	}
	emitter := &recordingAuditEmitter{}
	o, err := authn.New(authn.Config{LoginFlow: flow, AuditEmitter: emitter, StateRefSigner: newSigner(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	st, step, err := o.Tick(t.Context(), initialState(), authn.Input{Now: fakeNow()})
	if err != nil || step.Prompt == nil {
		t.Fatalf("primary Tick = %+v, %v; want the password prompt", step, err)
	}
	st, step, err = submitValues(o, st, step.Prompt, map[string]string{"password": "x"})
	return o, emitter, st, step, err
}

// TestRiskStepUp_BeginsFirstEnrolledCandidate pins that the step-up runs
// whichever demanded factor the user holds, in the assessor's order.
func TestRiskStepUp_BeginsFirstEnrolledCandidate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name          string
		passkey, totp bool
		want          string
	}{
		{name: "totp only", totp: true, want: "auth.totp"},
		{name: "both", passkey: true, totp: true, want: "auth.passkey"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, _, _, step, err := riskStepUp(t,
				neverRule(authn.LoginFlowStep{Kind: "totp", Authenticator: probed(op.FactorTOTP, tc.totp)}),
				neverRule(authn.LoginFlowStep{Kind: "passkey", Authenticator: probed(op.FactorPasskey, tc.passkey)}),
			)
			if err != nil || step.Prompt == nil || step.Prompt.Type != tc.want {
				t.Fatalf("answer = %+v, %v; want the %s prompt", step, err, tc.want)
			}
		})
	}
}

// TestRiskStepUp_NoneEnrolledFailsClosed pins that declared candidates the
// user holds none of end the attempt as not enrolled, audited once.
func TestRiskStepUp_NoneEnrolledFailsClosed(t *testing.T) {
	t.Parallel()

	_, emitter, _, step, err := riskStepUp(t,
		neverRule(authn.LoginFlowStep{Kind: "totp", Authenticator: probed(op.FactorTOTP, false)}),
		neverRule(authn.LoginFlowStep{Kind: "passkey", Authenticator: probed(op.FactorPasskey, false)}),
	)
	if !errors.Is(err, authn.ErrFactorNotEnrolled) || step.Prompt != nil || step.Result != nil {
		t.Fatalf("answer = %+v, %v; want ErrFactorNotEnrolled", step, err)
	}
	assertBeginFailed(t, emitter.snapshot(), "passkey", "not_enrolled")
}

// TestRiskStepUp_ProbeErrorFailsClosed pins that a failed enrolment probe
// ends the attempt as a fault rather than picking another candidate.
func TestRiskStepUp_ProbeErrorFailsClosed(t *testing.T) {
	t.Parallel()

	probeErr := errors.New("store unavailable")
	passkey := probed(op.FactorPasskey, false)
	passkey.err = probeErr
	_, emitter, _, step, err := riskStepUp(t,
		neverRule(authn.LoginFlowStep{Kind: "totp", Authenticator: probed(op.FactorTOTP, true)}),
		neverRule(authn.LoginFlowStep{Kind: "passkey", Authenticator: passkey}),
	)
	if !errors.Is(err, probeErr) || step.Prompt != nil || step.Result != nil {
		t.Fatalf("answer = %+v, %v; want the probe error", step, err)
	}
	assertBeginFailed(t, emitter.snapshot(), "passkey", "error")
}

// TestRiskStepUp_OneOfInnerCandidateCompletesOneOf pins that a candidate
// declared inside a one-of step is begun directly and completes that
// one-of step, leaving no choice pending.
func TestRiskStepUp_OneOfInnerCandidateCompletesOneOf(t *testing.T) {
	t.Parallel()

	const kind = "one_of(passkey,totp)"
	o, _, st, step, err := riskStepUp(t, neverRule(oneOfStep(kind, authn.UnenrolledDeny,
		authn.LoginFlowStep{Kind: "passkey", Authenticator: probed(op.FactorPasskey, false)},
		authn.LoginFlowStep{Kind: "totp", Authenticator: probed(op.FactorTOTP, true)},
	)))
	if err != nil || step.Prompt == nil || step.Prompt.Type != "auth.totp" {
		t.Fatalf("answer = %+v, %v; want the auth.totp prompt", step, err)
	}
	st, step, err = submitValues(o, st, step.Prompt, map[string]string{"code": "123456"})
	if err != nil || step.Result == nil {
		t.Fatalf("totp answer = %+v, %v; want the terminal Result", step, err)
	}
	if want := []string{"password", "totp", kind}; !slices.Equal(st.CompletedStepKinds, want) {
		t.Errorf("CompletedStepKinds = %v, want %v", st.CompletedStepKinds, want)
	}
	if st.PendingOneOfKind != "" || st.OfferedFactorKinds != nil {
		t.Errorf("pending/offered = %q/%v, want none", st.PendingOneOfKind, st.OfferedFactorKinds)
	}
}
