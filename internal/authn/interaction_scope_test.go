package authn_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// TestInteractionScope_BoundedByRequest pins that a custom interaction,
// whether it answers at once or after a screen, cannot approve a scope the
// request did not carry.
//
// Tracks: CVE-2026-125931 — an approval step granted scopes beyond the
// authorization request.
func TestInteractionScope_BoundedByRequest(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		screen   bool
		approved []string
		refused  bool
	}{
		{name: "immediate subset", approved: []string{"openid"}},
		{name: "immediate extra", approved: []string{"openid", "admin"}, refused: true},
		{name: "screen subset", screen: true, approved: []string{"openid"}},
		{name: "screen extra", screen: true, approved: []string{"openid", "admin"}, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			result := interaction.Step{Result: &interaction.Result{Scope: tc.approved}}
			ix := &stubInteraction{
				name:    "myorg.approval",
				trigger: op.TriggerBeforeAuthn,
				beginFn: func(context.Context, op.BeginInput) (interaction.Step, error) {
					if tc.screen {
						return interaction.Step{Prompt: &interaction.Prompt{Type: "myorg.approval", Data: interaction.PasswordPromptData{}}}, nil
					}
					return result, nil
				},
				continueFn: func(context.Context, op.ContinueInput) (interaction.Step, error) { return result, nil },
			}
			o, err := authn.New(authn.Config{
				LoginFlow:      chainFlow(t, buildSuccessAuthenticator(op.FactorPassword, op.AAL1, "pwd")),
				Interactions:   []op.Interaction{ix},
				StateRefSigner: newSigner(t),
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			st := initialState()
			st.RequestedScopes = []string{"openid", "profile"}
			st, step, err := o.Tick(context.Background(), st, authn.Input{Now: fakeNow()})
			if tc.screen {
				if err != nil {
					t.Fatalf("first Tick: %v", err)
				}
				st, _, err = submitValues(o, st, step.Prompt, nil)
			}
			if tc.refused {
				if !errors.Is(err, authn.ErrFactorAbort) || st.ScopeApprovalRecorded {
					t.Fatalf("err = %v, ApprovedScopes = %v; want ErrFactorAbort and nothing recorded", err, st.ApprovedScopes)
				}
				return
			}
			if err != nil || !slices.Equal(st.ApprovedScopes, tc.approved) {
				t.Fatalf("err = %v, ApprovedScopes = %v; want %v", err, st.ApprovedScopes, tc.approved)
			}
		})
	}
}
