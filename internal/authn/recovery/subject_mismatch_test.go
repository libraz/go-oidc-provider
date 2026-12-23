package recovery_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/recovery"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
)

// copiedBatchStore answers every Get with owner's batch, as a store whose
// row was copied under another subject's key does.
type copiedBatchStore struct {
	store.RecoveryStore
	owner string
}

func (s *copiedBatchStore) Get(ctx context.Context, _ string) (*store.RecoveryBatch, error) {
	return s.RecoveryStore.Get(ctx, s.owner)
}

// TestAuthenticator_BatchOfAnotherSubjectFailsClosed pins that a code from
// the batch owner's sheet neither authenticates the requested subject nor
// is spent.
func TestAuthenticator_BatchOfAnotherSubjectFailsClosed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	const requested = "user-bob"
	f := newAdapterFixture(t)
	auth, err := recovery.NewAuthenticator(&recovery.Verifier{Clock: f.clock}, &copiedBatchStore{RecoveryStore: f.store, owner: f.subject})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	step, err := auth.Continue(ctx, op.ContinueInput{
		Subject:    requested,
		AuthTime:   f.authTime,
		Submission: interaction.FormSubmission{Values: map[string]string{recovery.CodeFieldName: f.plaintext[0]}},
	})
	if err == nil || step.Result != nil {
		t.Fatalf("Continue = %+v, %v; want an error and no Result", step, err)
	}
	if errors.Is(err, authn.ErrFactorRetry) || errors.Is(err, authn.ErrFactorAbort) {
		t.Errorf("err = %v, want a store fault rather than a verdict on the code", err)
	}
	batch, err := f.store.Get(ctx, f.subject)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !batch.Codes[0].ConsumedAt.IsZero() {
		t.Error("the owner's code was spent")
	}

	if step, err := auth.Begin(ctx, op.BeginInput{Subject: requested, AuthTime: f.authTime}); err == nil {
		t.Errorf("Begin = %+v, want an error", step)
	}
	if enrolled, err := auth.Enrolled(ctx, requested); err == nil || enrolled {
		t.Errorf("Enrolled = %v, %v; want false and an error", enrolled, err)
	}
}
