package emailotp_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/emailotp"
	opauthn "github.com/libraz/go-oidc-provider/op/authn"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

const captchaScreen = "captcha"

// passingCaptcha is a captcha step that accepts any token.
type passingCaptcha struct{}

func (passingCaptcha) Type() opauthn.FactorType { return "captcha" }
func (passingCaptcha) AAL() opauthn.AAL         { return 0 }
func (passingCaptcha) AMR() string              { return "" }
func (passingCaptcha) Prompts() []string        { return []string{captchaScreen} }

func (passingCaptcha) Begin(context.Context, authn.BeginInput) (interaction.Step, error) {
	return interaction.Step{Prompt: &interaction.Prompt{Type: captchaScreen, Data: interaction.CaptchaPromptData{}}}, nil
}

func (passingCaptcha) Continue(context.Context, authn.ContinueInput) (interaction.Step, error) {
	return interaction.Step{Result: &interaction.Result{}}, nil
}

// TestCaptchaInterposed_KeepsDeliveredCodeRedeemable pins that a captcha
// shown on the code-entry screen, after a wrong code or on a reload, returns
// to code entry, sends no second mail and leaves the code redeemable.
func TestCaptchaInterposed_KeepsDeliveredCodeRedeemable(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		interpose func(t *testing.T, f *reloadFixture, verify interaction.Step) interaction.Step
	}{
		{"after a wrong code", func(t *testing.T, f *reloadFixture, verify interaction.Step) interaction.Step {
			t.Helper()
			return f.tick(t, verify.Prompt, emailotp.CodeFieldName, "000000")
		}},
		{"on a reload", func(t *testing.T, f *reloadFixture, _ interaction.Step) interaction.Step {
			t.Helper()
			return f.load(t)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newReloadFixture(t)
			demand := false
			flow, err := authn.CompileLoginFlow(authn.LoginFlowSpec{
				Primary: authn.LoginFlowStep{Kind: "primary", Authenticator: f.auth},
				Rules: []authn.LoginFlowRule{
					{
						When: func(authn.LoginFlowContext) bool { return demand },
						Then: authn.LoginFlowStep{Kind: "captcha", Authenticator: passingCaptcha{}, IsCaptcha: true},
					},
					{
						When: func(authn.LoginFlowContext) bool { return true },
						Then: authn.LoginFlowStep{Kind: "email_otp", Authenticator: f.auth},
					},
				},
			})
			if err != nil {
				t.Fatalf("CompileLoginFlow: %v", err)
			}
			signer, err := authn.NewStateRefSigner(bytes.Repeat([]byte{0xAB}, 32))
			if err != nil {
				t.Fatalf("NewStateRefSigner: %v", err)
			}
			if f.o, err = authn.New(authn.Config{LoginFlow: flow, StateRefSigner: signer}); err != nil {
				t.Fatalf("New: %v", err)
			}

			verify := f.send(t)
			demand = true
			assertPromptType(t, tc.interpose(t, f, verify), captchaScreen)
			challenge := f.load(t)
			assertPromptType(t, challenge, captchaScreen)
			demand = false
			back := f.tick(t, challenge.Prompt, "token", "ok")
			assertPromptType(t, back, emailotp.PromptTypeVerify)
			msg, sent := f.mailer.snapshot()
			if sent != 1 {
				t.Fatalf("mails sent = %d, want 1", sent)
			}
			if done := f.tick(t, back.Prompt, emailotp.CodeFieldName, msg.Code); done.Result == nil {
				t.Fatalf("delivered code after the captcha = %+v, want the Result", done)
			}
			if f.st.SuspendedStepKind != "" || f.st.SuspendedScratch != nil {
				t.Errorf("suspended ceremony %q left behind", f.st.SuspendedStepKind)
			}
		})
	}
}
