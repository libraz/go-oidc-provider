package op_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	opaudit "github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/store"
)

type otherRecoveryBatch struct{ store.RecoveryStore }

func (otherRecoveryBatch) Get(_ context.Context, subject string) (*store.RecoveryBatch, error) {
	return &store.RecoveryBatch{Subject: subject + " "}, nil
}

type otherUser struct{ store.UserStore }

func (otherUser) FindBySubject(_ context.Context, subject string) (*store.User, error) {
	return &store.User{Subject: subject + " ", Claims: map[string]any{"email": "somebody.else@example.com"}}, nil
}

// TestFactorChoice_RecordOfAnotherSubjectFailsTheStep offers a factor whose
// store answers with the record of another subject next to TOTP, which works.
// The store is not trusted to say which factors are enrolled. The fault is
// reported and counts as no failed attempt of the user.
func TestFactorChoice_RecordOfAnotherSubjectFailsTheStep(t *testing.T) {
	t.Parallel()

	for name, factor := range map[string]func(*ucFixture) op.Step{
		"recovery code": func(f *ucFixture) op.Step {
			return op.StepRecoveryCode{Store: otherRecoveryBatch{f.st.RecoveryCodes()}}
		},
		"email OTP": func(f *ucFixture) op.Step {
			return op.StepEmailOTP{Store: f.st.EmailOTPs(), Sender: discardMail{}, Users: otherUser{f.st.Users()}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newUCFixture(t, ucJSONDriver, func(f *ucFixture) op.LoginFlow {
				choice := op.StepOneOf{Steps: []op.Step{f.totpStep(), factor(f)}, IfNoneEnrolled: op.UnenrolledSkip}
				return op.LoginFlow{Primary: f.passwordStep(), Rules: []op.Rule{op.RuleAlways(choice)}}
			})
			f.seedArgonUser()
			f.enrollTOTP()

			resp := f.post(f.open(ucClient), ucCredentials())
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", resp.StatusCode)
			}
			for event, want := range map[opaudit.Event]int{
				opaudit.LoginSuccess: 1, opaudit.StepBeginFailed: 1, opaudit.EndpointServerError: 1, opaudit.LoginFailed: 0,
			} {
				if got := len(f.audit.named(event)); got != want {
					t.Errorf("%d %s events, want %d", got, event, want)
				}
			}
			if n := f.failedCount(); n != 0 {
				t.Errorf("%d failed attempts counted, want none", n)
			}
		})
	}
}
