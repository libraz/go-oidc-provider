package totp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/internal/authn/totp"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// lockOnGetStore runs lock once, while an admitted code is being checked.
type lockOnGetStore struct {
	store.TOTPStore
	lock func()
}

func (s *lockOnGetStore) Get(ctx context.Context, subject string) (*store.TOTPRecord, error) {
	if lock := s.lock; lock != nil {
		s.lock = nil
		lock()
	}
	return s.TOTPStore.Get(ctx, subject)
}

// TestAuthenticator_LockDuringVerifyRefusesCorrectCode pins that a correct
// code admitted before the shared lock engaged neither logs in nor lifts
// the lock, and stays usable once the lock is gone.
func TestAuthenticator_LockDuringVerifyRefusesCorrectCode(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAdapterFixture(t)
	locks := inmem.New(inmem.WithClock(f.clock)).AuthnLockouts()
	counter, err := lockout.New(locks, f.clock)
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	racing := &lockOnGetStore{TOTPStore: f.store, lock: func() {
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
	in := op.ContinueInput{
		Subject:    f.subject,
		AuthTime:   f.authTime,
		Submission: interaction.FormSubmission{Values: map[string]string{totp.CodeFieldName: totp.Code(f.secret, f.authTime)}},
	}

	step, err := auth.WithLockout(counter).Continue(ctx, in)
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
	if step, err := auth.Continue(ctx, in); err != nil || step.Result == nil {
		t.Errorf("the refused code without the lock = (%+v, %v), want it unspent", step, err)
	}
}

// lockOnSwapStore locks the record just before the first counter write.
type lockOnSwapStore struct {
	store.TOTPStore
	until time.Time
	done  bool
}

func (s *lockOnSwapStore) CompareAndSwap(ctx context.Context, previous, next *store.TOTPRecord) error {
	if !s.done {
		s.done = true
		locked := *previous
		locked.LockedUntil = s.until
		if err := s.TOTPStore.CompareAndSwap(ctx, previous, &locked); err != nil {
			return err
		}
	}
	return s.TOTPStore.CompareAndSwap(ctx, previous, next)
}

// TestAuthenticator_WrongCodeEndingInRecordLockIsCounted pins that a wrong
// code reaches the shared counter also when the record itself ends the factor.
func TestAuthenticator_WrongCodeEndingInRecordLockIsCounted(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		prior int
		race  bool
		want  error
	}{
		"record requires a reset":               {prior: lockout.ThresholdLong - 1, want: totp.ErrResetRequired},
		"record locked by a concurrent request": {race: true, want: totp.ErrLocked},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newAdapterFixture(t)
			rec, err := f.store.Get(ctx, f.subject)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			seeded := *rec
			seeded.FailedCount, seeded.FirstFailureAt = tc.prior, f.clock.Now()
			if err := f.store.CompareAndSwap(ctx, rec, &seeded); err != nil {
				t.Fatalf("seed: %v", err)
			}
			locks := inmem.New(inmem.WithClock(f.clock)).AuthnLockouts()
			counter, err := lockout.New(locks, f.clock)
			if err != nil {
				t.Fatalf("lockout.New: %v", err)
			}
			auth, err := totp.NewAuthenticator(f.verifier, &lockOnSwapStore{TOTPStore: f.store, until: f.clock.Now().Add(time.Hour), done: !tc.race})
			if err != nil {
				t.Fatalf("NewAuthenticator: %v", err)
			}
			_, err = auth.WithLockout(counter).Continue(ctx, op.ContinueInput{
				Subject: f.subject, AuthTime: f.authTime,
				Submission: interaction.FormSubmission{Values: map[string]string{totp.CodeFieldName: "not-it"}},
			})
			if !errors.Is(err, tc.want) || !errors.Is(err, authn.ErrCredentialRejected) {
				t.Errorf("Continue err = %v, want %v as a rejected credential", err, tc.want)
			}
			if got := crossFactorFailures(t, locks, f.subject); got != 1 {
				t.Errorf("shared failures = %d, want 1", got)
			}
		})
	}
}
