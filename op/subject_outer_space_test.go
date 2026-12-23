package op_test

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestProvider_UnusableSubjectIsConfigurationError pins that the calls
// that act on a subject's records refuse one with outer white space, which a store
// may compare as equal to the one without, and one no shipped store can hold.
func TestProvider_UnusableSubjectIsConfigurationError(t *testing.T) {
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
		for subject, want := range map[string]string{
			erasedSubject + " ":      "leading or trailing white space",
			" " + erasedSubject:      "leading or trailing white space",
			erasedSubject + "\u00a0": "leading or trailing white space",
			strings.Repeat("s", 256): "at most 255 characters",
			erasedSubject + "\x00":   "at most 255 characters",
			erasedSubject + "\xff":   "at most 255 characters",
		} {
			t.Run(name+"/"+strconv.QuoteToASCII(subject), func(t *testing.T) {
				t.Parallel()
				st := newErasureStore()
				users := newErasureUsers()
				p := newErasureOP(t, st, st, users, op.LoginFlow{Primary: op.PrimaryPassword{Store: users}})
				seedSubjectRecords(t, st, erasedSubject)

				assertConfigurationError(t, call(p, subject), name, want)
				assertSubjectRecords(t, st, erasedSubject, true, erasureFactors{})
			})
		}
	}
}
