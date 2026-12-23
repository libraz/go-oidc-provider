package emailotp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/emailotp"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// lockRaceStore commits race as a concurrent writer would, once, just before
// the next counter write.
type lockRaceStore struct {
	store.EmailOTPStore
	race func(*store.EmailOTPRecord)
}

func (s *lockRaceStore) CompareAndSwap(ctx context.Context, previous, next *store.EmailOTPRecord) error {
	if race := s.race; race != nil {
		s.race = nil
		winner := *previous
		race(&winner)
		if err := s.EmailOTPStore.CompareAndSwap(ctx, previous, &winner); err != nil {
			return err
		}
	}
	return s.EmailOTPStore.CompareAndSwap(ctx, previous, next)
}

type lockRaceFixture struct {
	now     time.Time
	auth    *emailotp.Authenticator
	racing  *lockRaceStore
	counter *lockout.Counter
}

func newLockRaceFixture(t *testing.T) *lockRaceFixture {
	t.Helper()
	now := time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)
	clock := &emailotp.FakeClock{T: now}
	st := inmem.New(inmem.WithClock(clock))
	racing := &lockRaceStore{EmailOTPStore: st.EmailOTPs()}
	mailer := &recordingMailer{}
	auth, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer: mailer, Store: racing, Clock: clock, SendLatencyPad: -1,
		Users: &fakeUsers{users: map[string]*store.User{
			"sub-1": {Subject: "sub-1", Claims: map[string]any{"email": "alice@example.com"}},
		}},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	counter, err := lockout.New(st.AuthnLockouts(), clock)
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	driveSendStep(t, auth, mailer, "sub-1")
	return &lockRaceFixture{now: now, auth: auth.WithLockout(counter), racing: racing, counter: counter}
}

// TestContinueVerify_WrongCodeEndingInRecordStateIsCounted pins that a wrong
// code reaches the shared counter also when the record itself ends the factor.
func TestContinueVerify_WrongCodeEndingInRecordStateIsCounted(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		prior    int
		race     func(*store.EmailOTPRecord)
		want     error
		rejected bool
	}{
		"requires a reset": {prior: lockout.ThresholdLong - 1, want: emailotp.ErrResetRequired, rejected: true},
		"locked by a concurrent request": {
			race: func(r *store.EmailOTPRecord) { r.LockedUntil = r.ExpiresAt }, want: emailotp.ErrLocked, rejected: true,
		},
		"expired by a concurrent request": {
			race: func(r *store.EmailOTPRecord) { r.ExpiresAt = r.SentAt }, want: emailotp.ErrExpired,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newLockRaceFixture(t)
			rec, err := f.racing.Get(ctx, "sub-1")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			seeded := *rec
			seeded.FailedCount, seeded.FirstFailureAt = tc.prior, f.now
			if err := f.racing.CompareAndSwap(ctx, rec, &seeded); err != nil {
				t.Fatalf("seed: %v", err)
			}
			f.racing.race = tc.race

			_, err = f.auth.Continue(ctx, authn.ContinueInput{
				Subject: "sub-1", AuthTime: f.now, Scratch: emailotp.ScratchVerify,
				Submission: interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: "not-it"}},
			})
			if !errors.Is(err, tc.want) || errors.Is(err, authn.ErrCredentialRejected) != tc.rejected {
				t.Errorf("Continue err = %v, want %v (rejected credential: %t)", err, tc.want, tc.rejected)
			}
			st, err := f.counter.Status(ctx, "sub-1")
			if err != nil || st.Remaining != lockout.ThresholdShort-1 {
				t.Errorf("Status = %+v, %v; want one failure counted", st, err)
			}
		})
	}
}
