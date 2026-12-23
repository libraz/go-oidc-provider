package totp_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/internal/authn/totp"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// lockOnAcceptStore engages the cross-factor lock while the accepted code
// is being persisted.
type lockOnAcceptStore struct {
	store.TOTPStore
	lock func()
}

func (s *lockOnAcceptStore) Accept(ctx context.Context, r *store.TOTPRecord) error {
	s.lock()
	return s.TOTPStore.Accept(ctx, r)
}

// TestAuthenticator_LockDuringVerifyRefusesCorrectCode pins that a correct
// code admitted before the shared lock engaged neither logs in nor lifts
// the lock.
func TestAuthenticator_LockDuringVerifyRefusesCorrectCode(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAdapterFixture(t)
	locks := inmem.New(inmem.WithClock(f.clock)).AuthnLockouts()
	counter, err := lockout.New(locks, f.clock)
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	racing := &lockOnAcceptStore{TOTPStore: f.store, lock: func() {
		for i := range lockout.ThresholdShort - 1 {
			if _, err := recordFailure(ctx, counter, f.subject); err != nil {
				t.Errorf("RecordFailure %d: %v", i+1, err)
			}
		}
	}}
	auth, err := totp.NewAuthenticator(f.verifier, racing)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	step, err := auth.WithLockout(counter).Continue(ctx, op.ContinueInput{
		Subject:    f.subject,
		AuthTime:   f.authTime,
		Submission: interaction.FormSubmission{Values: map[string]string{totp.CodeFieldName: totp.Code(f.secret, f.authTime)}},
	})
	if !errors.Is(err, totp.ErrLocked) {
		t.Fatalf("Continue err = %v, want ErrLocked", err)
	}
	if step.Result != nil {
		t.Errorf("Result = %+v, want none under a lock", step.Result)
	}
	rec, err := locks.Get(ctx, f.subject)
	if err != nil {
		t.Fatalf("AuthnLockouts.Get: %v", err)
	}
	if rec.FailedCount != lockout.ThresholdShort || rec.LockedUntil.IsZero() {
		t.Errorf("record = %+v, want the lock intact", rec)
	}
}
