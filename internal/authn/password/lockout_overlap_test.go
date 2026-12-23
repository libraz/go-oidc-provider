package password_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/internal/authn/password"
)

// gatedScheme holds each verify until release is closed.
type gatedScheme struct {
	*fakeScheme
	release chan struct{}
	err     error
}

func (s *gatedScheme) Verify(ctx context.Context, enc []byte, pw string) (bool, error) {
	<-s.release
	if s.err != nil {
		return false, s.err
	}
	return s.fakeScheme.Verify(ctx, enc, pw)
}

// TestPasswordLockout_OverlappingGuessesAreBounded confirms that guesses
// submitted together are checked against the password no more often than
// the threshold allows.
func TestPasswordLockout_OverlappingGuessesAreBounded(t *testing.T) {
	t.Parallel()
	f := newLegacyFixture(t, "legacy:"+testPassword, nil, false)
	gate := &gatedScheme{fakeScheme: f.scheme, release: make(chan struct{})}
	f.auth = f.auth.WithConfig(password.Config{LegacySchemes: []password.LegacyScheme{gate}})

	const guesses = 2 * lockout.ThresholdShort
	var wg, refused sync.WaitGroup
	refused.Add(guesses - lockout.ThresholdShort)
	for range guesses {
		wg.Go(func() {
			if _, err := f.try(lockoutWrongPassword); !errors.Is(err, password.ErrInvalidCredentials) {
				t.Errorf("wrong password: err=%v want ErrInvalidCredentials", err)
			}
			select {
			case <-gate.release:
			default:
				refused.Done() // answered while the admitted checks still wait
			}
		})
	}
	refused.Wait()
	close(gate.release)
	wg.Wait()
	if got := f.scheme.verifies.Load(); got != lockout.ThresholdShort {
		t.Errorf("password checked %d times for %d guesses, want %d", got, guesses, lockout.ThresholdShort)
	}
}

// TestPasswordLockout_VerifyFaultDoesNotSpendAnAttempt fails the check with
// one attempt left and then signs in with the right password.
func TestPasswordLockout_VerifyFaultDoesNotSpendAnAttempt(t *testing.T) {
	t.Parallel()
	f := newLegacyFixture(t, "legacy:"+testPassword, nil, false)
	for range lockout.ThresholdShort - 1 {
		if _, err := recordFailure(context.Background(), f.counter, testSubject); err != nil {
			t.Fatalf("record failure: %v", err)
		}
	}
	open := make(chan struct{})
	close(open)
	boom := errors.New("directory down")
	healthy := f.auth
	f.auth = healthy.WithConfig(password.Config{LegacySchemes: []password.LegacyScheme{
		&gatedScheme{fakeScheme: f.scheme, release: open, err: boom},
	}})
	if _, err := f.try(testPassword); !errors.Is(err, boom) {
		t.Fatalf("err=%v want the scheme's fault", err)
	}
	f.auth = healthy
	if _, err := f.try(testPassword); err != nil {
		t.Errorf("right password on the last attempt: %v", err)
	}
	status, err := f.counter.Status(context.Background(), testSubject)
	if err != nil || status.Remaining != 1 {
		t.Errorf("Status = %+v, %v; want one attempt left", status, err)
	}
}
