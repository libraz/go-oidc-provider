package authn_test

import (
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// TestChooserPick_UnservablePickDemandsFreshRedirect pins that picking a
// session that may not serve the request demands a fresh upstream login,
// although the entry session raised no demand at chain start. An accepted
// pick reaches the redirect step only through a rule, without the demand.
func TestChooserPick_UnservablePickDemandsFreshRedirect(t *testing.T) {
	t.Parallel()

	chooser := &stubInteraction{
		name:    authn.BuiltinChooserName,
		trigger: op.TriggerBeforeAuthn,
		beginFn: func(context.Context, op.BeginInput) (interaction.Step, error) {
			return interaction.Step{Result: &interaction.Result{Subject: "user-2"}}, nil
		},
	}
	for _, servable := range []bool{false, true} {
		r := newFakeRedirector()
		step := redirectStep(r)
		spec := authn.LoginFlowSpec{Primary: step}
		if servable {
			spec = authn.LoginFlowSpec{
				Primary: authn.LoginFlowStep{Kind: "password", Authenticator: successAuth(op.FactorPassword, op.AAL1, "pwd", "user-2")},
				Rules:   []authn.LoginFlowRule{{When: func(authn.LoginFlowContext) bool { return true }, Then: step}},
			}
		}
		flow, err := authn.CompileLoginFlow(spec)
		if err != nil {
			t.Fatalf("CompileLoginFlow: %v", err)
		}
		o, err := authn.New(authn.Config{
			LoginFlow:      flow,
			Interactions:   []op.Interaction{chooser},
			StateRefSigner: newSigner(t),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		in := authn.Input{Now: fakeNow(), ChooserPick: func(context.Context, authn.State) *authn.EntryAuthn {
			if !servable {
				return nil
			}
			return &authn.EntryAuthn{Subject: "user-2", AuthTime: fakeNow()}
		}}
		st := initialState()
		st.Phase = authn.PhaseBeforeAuthn
		st, out, err := o.Tick(context.Background(), st, in)
		if err != nil {
			t.Fatalf("Tick (servable=%t): %v", servable, err)
		}
		requireOutbound(t, st, out)
		if got := r.authorizeCalls()[0].ReauthRequired; got == servable {
			t.Errorf("servable=%t: ReauthRequired = %t, want %t", servable, got, !servable)
		}
	}
}
