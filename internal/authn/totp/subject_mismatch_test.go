package totp_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/totp"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// copiedRowStore answers every Get with owner's record, as a store whose
// row was copied under another subject's key does.
type copiedRowStore struct {
	store.TOTPStore
	owner string
}

func (s *copiedRowStore) Get(ctx context.Context, _ string) (*store.TOTPRecord, error) {
	return s.TOTPStore.Get(ctx, s.owner)
}

// TestAuthenticator_RecordOfAnotherSubjectFailsClosed pins that a code
// valid for the record's own Subject does not authenticate the subject the
// record was requested for.
func TestAuthenticator_RecordOfAnotherSubjectFailsClosed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	const requested = "user-bob"
	f := newAdapterFixture(t)
	auth, err := totp.NewAuthenticator(f.verifier, &copiedRowStore{TOTPStore: f.store, owner: f.subject})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	step, err := auth.Continue(ctx, op.ContinueInput{
		Subject:    requested,
		AuthTime:   f.authTime,
		Submission: interaction.FormSubmission{Values: map[string]string{totp.CodeFieldName: totp.Code(f.secret, f.authTime)}},
	})
	if err == nil || step.Result != nil {
		t.Fatalf("Continue = %+v, %v; want an error and no Result", step, err)
	}
	if errors.Is(err, authn.ErrFactorRetry) || errors.Is(err, authn.ErrFactorAbort) {
		t.Errorf("err = %v, want a store fault rather than a verdict on the code", err)
	}
	rec, err := f.store.Get(ctx, f.subject)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rec.LastAcceptedStep != 0 || rec.FailedCount != 0 {
		t.Errorf("owner's record = %+v, want it untouched", rec)
	}

	if step, err := auth.Begin(ctx, op.BeginInput{Subject: requested, AuthTime: f.authTime}); err == nil {
		t.Errorf("Begin = %+v, want an error", step)
	}
	if enrolled, err := auth.Enrolled(ctx, requested); err == nil || enrolled {
		t.Errorf("Enrolled = %v, %v; want false and an error", enrolled, err)
	}
}
