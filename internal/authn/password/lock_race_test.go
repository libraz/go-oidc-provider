package password_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/internal/authn/password"
	"github.com/libraz/go-oidc-provider/op/store"
)

// readHookStore runs afterRead once, after the next Get took its
// snapshot, so concurrent failures commit behind a lock check.
type readHookStore struct {
	store.AuthnLockoutStore
	afterRead func()
}

func (s *readHookStore) Get(ctx context.Context, subject string) (*store.AuthnLockoutRecord, error) {
	rec, err := s.AuthnLockoutStore.Get(ctx, subject)
	if hook := s.afterRead; hook != nil {
		s.afterRead = nil
		hook()
	}
	return rec, err
}

// engageLock commits failures until testSubject is locked.
func engageLock(t *testing.T, c *lockout.Counter) {
	t.Helper()
	for {
		_, err := recordFailure(context.Background(), c, testSubject)
		if errors.Is(err, lockout.ErrLocked) {
			return
		}
		if err != nil {
			t.Errorf("record failure: %v", err)
			return
		}
	}
}

// TestPasswordLockout_LockDuringVerifyRefusesCorrectPassword pins that a
// correct password whose lock check predates the lock is still refused,
// with the answer any locked attempt gets.
func TestPasswordLockout_LockDuringVerifyRefusesCorrectPassword(t *testing.T) {
	t.Parallel()
	hooked := &readHookStore{}
	f := newLockoutFixture(t, func(s store.AuthnLockoutStore) store.AuthnLockoutStore {
		hooked.AuthnLockoutStore = s
		return hooked
	})
	hooked.afterRead = func() { engageLock(t, f.counter) }

	raced := f.try(testUsername, testPassword)
	if !errors.Is(raced, password.ErrInvalidCredentials) {
		t.Fatalf("correct password racing the lock: err=%v want ErrInvalidCredentials", raced)
	}
	locked := f.try(testUsername, testPassword)
	if locked == nil || raced.Error() != locked.Error() {
		t.Errorf("raced answer %q differs from the locked answer %v", raced, locked)
	}
	rec := f.record(t, testSubject)
	if rec.FailedCount != lockout.ThresholdShort || rec.LockedUntil.IsZero() {
		t.Errorf("record = %+v, want the lock intact", rec)
	}
}

// lockingScheme engages the lock while it verifies.
type lockingScheme struct {
	*fakeScheme
	lock func()
}

func (s *lockingScheme) Verify(ctx context.Context, enc []byte, pw string) (bool, error) {
	s.lock()
	return s.fakeScheme.Verify(ctx, enc, pw)
}

// TestPasswordLockout_LockDuringLegacyVerifySkipsRehash pins that the
// refusal comes before the legacy hash is upgraded.
func TestPasswordLockout_LockDuringLegacyVerifySkipsRehash(t *testing.T) {
	t.Parallel()
	f := newLegacyFixture(t, "legacy:"+testPassword, nil, true)
	f.auth = f.auth.WithConfig(password.Config{
		LegacySchemes: []password.LegacyScheme{&lockingScheme{fakeScheme: f.scheme, lock: func() { engageLock(t, f.counter) }}},
		HashUpdater:   f.updater,
	})

	if _, err := f.try(testPassword); !errors.Is(err, password.ErrInvalidCredentials) {
		t.Fatalf("correct legacy password racing the lock: err=%v want ErrInvalidCredentials", err)
	}
	if n := f.updater.calls.Load(); n != 0 {
		t.Errorf("rehash ran %d times for a refused login, want 0", n)
	}
}
