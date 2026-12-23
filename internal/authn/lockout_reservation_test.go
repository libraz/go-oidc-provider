package authn_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/emailotp"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/internal/authn/recovery"
	"github.com/libraz/go-oidc-provider/internal/authn/totp"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

var errFactorBackend = errors.New("factor store down")

type downTOTP struct{ store.TOTPStore }

func (downTOTP) Get(context.Context, string) (*store.TOTPRecord, error) { return nil, errFactorBackend }

type downRecovery struct{ store.RecoveryStore }

func (downRecovery) Get(context.Context, string) (*store.RecoveryBatch, error) {
	return nil, errFactorBackend
}

type downEmailOTP struct{ store.EmailOTPStore }

func (downEmailOTP) Get(context.Context, string) (*store.EmailOTPRecord, error) {
	return nil, errFactorBackend
}

// TestLockout_FaultDoesNotSpendAnAttempt fails the check of each factor
// with one attempt left. Counting the fault would lock the account.
func TestLockout_FaultDoesNotSpendAnAttempt(t *testing.T) {
	t.Parallel()
	factorCode := func(field string) interaction.FormSubmission {
		return interaction.FormSubmission{Values: map[string]string{field: "123456"}}
	}
	for name, tc := range map[string]struct {
		build func(t *testing.T, st *inmem.Store, c *lockout.Counter) op.Authenticator
		in    authn.ContinueInput
		want  error
	}{
		"totp": {
			build: func(t *testing.T, st *inmem.Store, c *lockout.Counter) op.Authenticator {
				t.Helper()
				a, err := totp.NewAuthenticator(&totp.Verifier{}, downTOTP{st.TOTPs()})
				if err != nil {
					t.Fatalf("NewAuthenticator: %v", err)
				}
				return a.WithLockout(c)
			},
			in: authn.ContinueInput{Submission: factorCode(totp.CodeFieldName)}, want: errFactorBackend,
		},
		"recovery": {
			build: func(t *testing.T, st *inmem.Store, c *lockout.Counter) op.Authenticator {
				t.Helper()
				a, err := recovery.NewAuthenticator(&recovery.Verifier{}, downRecovery{st.RecoveryCodes()})
				if err != nil {
					t.Fatalf("NewAuthenticator: %v", err)
				}
				return a.WithLockout(c)
			},
			in: authn.ContinueInput{Submission: factorCode(recovery.CodeFieldName)}, want: errFactorBackend,
		},
		"email code": {
			build: func(t *testing.T, st *inmem.Store, c *lockout.Counter) op.Authenticator {
				t.Helper()
				a, err := emailotp.NewAuthenticator(emailotp.Config{
					Mailer: emailotp.MailerFunc(func(context.Context, emailotp.Message) error { return nil }),
					Store:  downEmailOTP{st.EmailOTPs()}, Users: st.Users(),
				})
				if err != nil {
					t.Fatalf("NewAuthenticator: %v", err)
				}
				return a.WithLockout(c)
			},
			in:   authn.ContinueInput{Submission: factorCode(emailotp.CodeFieldName), Scratch: []byte("verify")},
			want: errFactorBackend,
		},
		"counted external step": {
			build: func(_ *testing.T, _ *inmem.Store, c *lockout.Counter) op.Authenticator {
				return authn.WithLockoutCounter(&stubAuthenticator{
					typeID: "myorg.sms", aal: op.AAL2,
					continueFn: func(context.Context, op.ContinueInput) (interaction.Step, error) {
						return interaction.Step{}, errFactorBackend
					},
				}, c)
			},
			want: errFactorBackend,
		},
		"counted external step asking for more input": {
			build: func(_ *testing.T, _ *inmem.Store, c *lockout.Counter) op.Authenticator {
				return authn.WithLockoutCounter(&stubAuthenticator{
					typeID: "myorg.sms", aal: op.AAL2,
					continueFn: func(context.Context, op.ContinueInput) (interaction.Step, error) {
						return interaction.Step{Prompt: &interaction.Prompt{Type: "myorg.sms"}}, nil
					},
				}, c)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := &lockoutClock{t: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
			st := inmem.New(inmem.WithClock(clock))
			counter, err := lockout.New(st.AuthnLockouts(), clock)
			if err != nil {
				t.Fatalf("lockout.New: %v", err)
			}
			for range lockout.ThresholdShort - 1 {
				if _, err := recordFailure(context.Background(), counter, lockoutSubject); err != nil {
					t.Fatalf("record failure: %v", err)
				}
			}
			in := tc.in
			in.Subject = lockoutSubject
			if _, err := tc.build(t, st, counter).Continue(context.Background(), in); !errors.Is(err, tc.want) {
				t.Fatalf("Continue err = %v, want %v", err, tc.want)
			}
			status, err := counter.Status(context.Background(), lockoutSubject)
			if err != nil || status.Locked || status.Remaining != 1 {
				t.Errorf("Status = %+v, %v; want the last attempt still available", status, err)
			}
		})
	}
}
