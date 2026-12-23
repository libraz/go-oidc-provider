package op_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestProvider_SubjectOuterSpaceIsConfigurationError pins that the calls
// that act on a subject's records refuse one with outer white space. A store
// that compares "alice " and "alice" as equal would act on alice.
func TestProvider_SubjectOuterSpaceIsConfigurationError(t *testing.T) {
	t.Parallel()

	calls := map[string]func(p *op.Provider, subject string) error{
		"RevokeSubject": func(p *op.Provider, subject string) error {
			return p.RevokeSubject(context.Background(), subject)
		},
		"ForgetSubject": func(p *op.Provider, subject string) error {
			return p.ForgetSubject(context.Background(), subject)
		},
		"EmitSecurityEvent": func(p *op.Provider, subject string) error {
			return p.EmitSecurityEvent(context.Background(), op.SessionRevoked{Subject: subject})
		},
	}
	for name, call := range calls {
		for _, subject := range []string{erasedSubject + " ", " " + erasedSubject, erasedSubject + "\u00a0"} {
			t.Run(name+"/"+strconv.QuoteToASCII(subject), func(t *testing.T) {
				t.Parallel()
				st := newErasureStore()
				users := newErasureUsers()
				p := newErasureOP(t, st, st, users, op.LoginFlow{Primary: op.PrimaryPassword{Store: users}})
				seedSubjectRecords(t, st, erasedSubject)

				assertConfigurationError(t, call(p, subject), name, "leading or trailing white space")
				assertSubjectRecords(t, st, erasedSubject, true, erasureFactors{})
			})
		}
	}
}
