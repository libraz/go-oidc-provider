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
// may compare as equal to the one without, and one that is not text.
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
			erasedSubject + "\x00":   "valid UTF-8 without a NUL byte",
			erasedSubject + "\xff":   "valid UTF-8 without a NUL byte",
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

// A store of the embedder's own may hold a subject from before sign-in
// limited its length, so revoking and erasing still reach it. Emitting an
// event keeps the limit.
func TestProvider_OverlongSubjectCanBeEnded(t *testing.T) {
	t.Parallel()
	subject := strings.Repeat("s", 256)
	for name, end := range map[string]func(*op.Provider) error{
		"RevokeSubject": func(p *op.Provider) error { return p.RevokeSubject(t.Context(), subject) },
		"ForgetSubject": func(p *op.Provider) error { return p.ForgetSubject(t.Context(), subject) },
	} {
		st := newErasureStore()
		users := newErasureUsers()
		p := newErasureOP(t, st, st, users, op.LoginFlow{Primary: op.PrimaryPassword{Store: users}})
		seedSubjectRecords(t, st, subject)

		assertConfigurationError(t, p.EmitSecurityEvent(t.Context(), op.SessionRevoked{Subject: subject}),
			"EmitSecurityEvent", "at most 255 characters")
		if err := end(p); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		grants, err := st.Grants().ListBySubject(t.Context(), subject)
		if err != nil || len(grants) != 0 {
			t.Errorf("%s left %d grants, err %v", name, len(grants), err)
		}
	}
}
