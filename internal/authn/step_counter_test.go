package authn_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// TestTick_StepCounterCountsIssuedPrompts pins that the counter moves only
// with a prompt that carries it: a state ref that cannot be issued leaves
// the state where the last delivered prompt put it.
func TestTick_StepCounterCountsIssuedPrompts(t *testing.T) {
	t.Parallel()

	screen := &stubInteraction{
		name:    "myorg.screen",
		trigger: op.TriggerBeforeAuthn,
		beginFn: func(context.Context, op.BeginInput) (interaction.Step, error) {
			return interaction.Step{Prompt: &interaction.Prompt{Type: "myorg.screen", Data: interaction.PasswordPromptData{}}}, nil
		},
	}
	for name, interactions := range map[string][]op.Interaction{
		"login step":  nil,
		"interaction": {screen},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			o, err := authn.New(authn.Config{
				LoginFlow:      chainFlow(t, buildSuccessAuthenticator(op.FactorPassword, op.AAL1, "pwd")),
				Interactions:   interactions,
				StateRefSigner: newSigner(t),
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			initial := initialState()
			st, step, err := o.Tick(context.Background(), initial, authn.Input{Now: fakeNow()})
			if err != nil || step.Prompt == nil || st.StepCounter != initial.StepCounter+1 {
				t.Fatalf("Tick = counter %d, prompt %v, err %v; want one prompt and one step", st.StepCounter, step.Prompt, err)
			}

			// A state ref cannot be issued without an interaction uid.
			initial.InteractionUID = ""
			st, step, err = o.Tick(context.Background(), initial, authn.Input{Now: fakeNow()})
			if !errors.Is(err, authn.ErrStateRefMalformed) || step.Prompt != nil {
				t.Fatalf("Tick without a uid = prompt %v, err %v; want ErrStateRefMalformed", step.Prompt, err)
			}
			if st.StepCounter != initial.StepCounter {
				t.Errorf("StepCounter = %d after a failed issue, want %d", st.StepCounter, initial.StepCounter)
			}
		})
	}
}
