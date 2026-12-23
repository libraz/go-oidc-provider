package authn_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// An embedder's step chooses its prompt type at run time. One that the
// interaction record cannot hold ends the attempt with a named error.
func TestTick_RefusesAPromptTypeNoStoreHolds(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		promptType string
		refused    bool
	}{
		"longest":  {strings.Repeat("p", 64), false},
		"too long": {strings.Repeat("p", 65), true},
		"NUL":      {"myorg.a\x00b", true},
	} {
		prompt := func() (interaction.Step, error) {
			return interaction.Step{Prompt: &interaction.Prompt{Type: tc.promptType}}, nil
		}
		factor := successAuth(op.FactorPassword, op.AAL1, "pwd", "")
		factor.beginFn = func(context.Context, op.BeginInput) (interaction.Step, error) { return prompt() }
		ix := &stubInteraction{
			name: "myorg.region", trigger: op.TriggerBeforeAuthn,
			beginFn: func(context.Context, op.BeginInput) (interaction.Step, error) { return prompt() },
		}
		for where, cfg := range map[string]authn.Config{
			"factor":      {LoginFlow: chainFlow(t, factor)},
			"interaction": {LoginFlow: chainFlow(t, successAuth(op.FactorPassword, op.AAL1, "pwd", "")), Interactions: []op.Interaction{ix}},
		} {
			t.Run(where+"/"+name, func(t *testing.T) {
				t.Parallel()
				cfg.StateRefSigner = newSigner(t)
				o, err := authn.New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				_, step, err := o.Tick(t.Context(), initialState(), authn.Input{Now: fakeNow()})
				if errors.Is(err, authn.ErrPromptType) != tc.refused || (err != nil) != tc.refused {
					t.Fatalf("err = %v, want refused = %v", err, tc.refused)
				}
				if !tc.refused && step.Prompt == nil {
					t.Error("no prompt emitted")
				}
			})
		}
	}
}
