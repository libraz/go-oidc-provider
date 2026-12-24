package authn_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

type directoryFunc func(sub string) (*store.User, error)

func (f directoryFunc) FindBySubject(_ context.Context, sub string) (*store.User, error) {
	return f(sub)
}

// TestActiveSubject_EveryFactor pins that no factor completes a sign-in for
// a subject the user store does not report.
//
// Tracks: GHSA-h69j-mjwp-pxw5 — a passkey login established a session for a
// disabled account the password path refused.
func TestActiveSubject_EveryFactor(t *testing.T) {
	t.Parallel()

	fault := errors.New("directory down")
	accepted := func(err error) bool { return err == nil }
	refused := func(err error) bool { return errors.Is(err, authn.ErrFactorAbort) }
	directories := []struct {
		name  string
		users store.UserStore
		check func(err error) bool
	}{
		{"active", directoryFunc(func(sub string) (*store.User, error) { return &store.User{Subject: sub}, nil }), accepted},
		{"none wired", nil, accepted},
		{"absent", directoryFunc(func(string) (*store.User, error) { return nil, store.ErrNotFound }), refused},
		{"another subject", directoryFunc(func(sub string) (*store.User, error) { return &store.User{Subject: sub + " "}, nil }), refused},
		{"nil record", directoryFunc(func(string) (*store.User, error) { return nil, nil }), refused}, //nolint:nilnil // the contract breach under test.
		{"fault", directoryFunc(func(string) (*store.User, error) { return nil, fault }), func(err error) bool {
			return errors.Is(err, fault) && !refused(err)
		}},
	}
	for _, factor := range []op.FactorType{op.FactorPassword, op.FactorPasskey, op.FactorTOTP, op.FactorEmailOTP, op.FactorRecoveryCode} {
		for _, dir := range directories {
			t.Run(string(factor)+"/"+dir.name, func(t *testing.T) {
				t.Parallel()

				o, err := authn.New(authn.Config{
					LoginFlow:      chainFlow(t, successAuth(factor, op.AAL1, "pwd", "user-1")),
					StateRefSigner: newSigner(t),
					Users:          dir.users,
				})
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				st, step, err := o.Tick(context.Background(), initialState(), authn.Input{Now: fakeNow()})
				if err != nil {
					t.Fatalf("first Tick: %v", err)
				}
				_, step, err = submitValues(o, st, step.Prompt, map[string]string{"password": "x"})
				if !dir.check(err) {
					t.Fatalf("err = %v", err)
				}
				if (err == nil) != (step.Result != nil) {
					t.Errorf("Result = %+v with err %v", step.Result, err)
				}
			})
		}
	}
}
