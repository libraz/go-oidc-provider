package op_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// The type of the current prompt is stored with the interaction in 64
// characters, so a longer label or declared prompt type is refused when the
// provider is built.
func TestExternalStep_BoundsLabelAndPromptTypes(t *testing.T) {
	t.Parallel()
	step := func(kind op.StepKind, prompts ...string) op.ExternalStep {
		return op.ExternalStep{
			Authenticator: &stubAuth{typeID: op.FactorType("myorg.factor"), aal: op.AAL1, amr: "pwd", prompts: prompts},
			KindLabel:     kind,
		}
	}
	const prefix = "myorg."
	fits, over := prefix+strings.Repeat("a", 58), prefix+strings.Repeat("a", 59)
	const labelRule, promptRule = "KindLabel must be at most 64 characters", "must be at most 64 characters"
	for name, tc := range map[string]struct {
		flow op.LoginFlow
		want string
	}{
		"longest":              {op.LoginFlow{Primary: step(op.StepKind(fits), fits)}, ""},
		"label over":           {op.LoginFlow{Primary: step(op.StepKind(over), fits)}, labelRule},
		"label over, a rule":   {op.LoginFlow{Primary: step("myorg.first", "p"), Rules: []op.Rule{stepRedirectAlways(step(op.StepKind(over), "p"))}}, labelRule},
		"label with a NUL":     {op.LoginFlow{Primary: step("myorg.a\x00b", "p")}, labelRule},
		"label, not UTF-8":     {op.LoginFlow{Primary: step("myorg.a\xff", "p")}, labelRule},
		"prompt with a NUL":    {op.LoginFlow{Primary: step("myorg.first", "p\x00")}, promptRule},
		"prompt, not UTF-8":    {op.LoginFlow{Primary: step("myorg.first", "p\xff")}, promptRule},
		"prompt type over":     {op.LoginFlow{Primary: step("myorg.first", "p", over)}, promptRule},
		"registration, prompt": {op.LoginFlow{Primary: step("myorg.first", "p"), Registration: step("myorg.signup", over)}, promptRule},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := op.New(append(validBaseOptsNoAuthn(t), op.WithLoginFlow(tc.flow))...)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("op.New: %v", err)
				}
				return
			}
			compileRequireConfigError(t, err, tc.want)
		})
	}
}
