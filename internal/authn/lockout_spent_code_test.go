package authn_test

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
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

// codeHooks run once each, ahead of the store call they are named after.
type codeHooks struct{ read, spend func() }

func fire(hook *func()) {
	if run := *hook; run != nil {
		*hook = nil
		run()
	}
}

type hookedTOTP struct {
	store.TOTPStore
	h *codeHooks
}

func (s hookedTOTP) Get(ctx context.Context, sub string) (*store.TOTPRecord, error) {
	fire(&s.h.read)
	return s.TOTPStore.Get(ctx, sub)
}

func (s hookedTOTP) Accept(ctx context.Context, r *store.TOTPRecord) error {
	fire(&s.h.spend)
	return s.TOTPStore.Accept(ctx, r)
}

type hookedRecovery struct {
	store.RecoveryStore
	h *codeHooks
}

func (s hookedRecovery) Get(ctx context.Context, sub string) (*store.RecoveryBatch, error) {
	fire(&s.h.read)
	return s.RecoveryStore.Get(ctx, sub)
}

func (s hookedRecovery) Consume(ctx context.Context, b *store.RecoveryBatch, slot int) error {
	fire(&s.h.spend)
	return s.RecoveryStore.Consume(ctx, b, slot)
}

type hookedEmailOTP struct {
	store.EmailOTPStore
	h *codeHooks
}

func (s hookedEmailOTP) Get(ctx context.Context, sub string) (*store.EmailOTPRecord, error) {
	fire(&s.h.read)
	return s.EmailOTPStore.Get(ctx, sub)
}

func (s hookedEmailOTP) Consume(ctx context.Context, r *store.EmailOTPRecord) error {
	fire(&s.h.spend)
	return s.EmailOTPStore.Consume(ctx, r)
}

// codeFactor is one second factor holding a correct, unspent code.
// uncounted is the same factor without the shared counter.
type codeFactor struct {
	counted, uncounted op.Authenticator
	in                 authn.ContinueInput
	hooks              *codeHooks
	counter            *lockout.Counter
	replayCounts       bool
}

func (f *codeFactor) fail(t *testing.T, n int) {
	t.Helper()
	for i := range n {
		if _, err := recordFailure(context.Background(), f.counter, lockoutSubject); err != nil {
			t.Errorf("record failure %d: %v", i+1, err)
		}
	}
}

func (f *codeFactor) assertFailures(t *testing.T, want int) {
	t.Helper()
	st, err := f.counter.Status(context.Background(), lockoutSubject)
	if err != nil || st.Remaining != lockout.ThresholdShort-want {
		t.Errorf("Status = %+v, %v; want %d failures counted", st, err, want)
	}
}

func forEachCodeFactor(t *testing.T, check func(t *testing.T, f *codeFactor)) {
	t.Helper()
	for name, build := range map[string]func(*testing.T, *inmem.Store, *lockoutClock, *codeFactor){
		"totp": buildTOTPCode, "recovery": buildRecoveryCode, "email code": buildEmailCode,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := &lockoutClock{t: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
			st := inmem.New(inmem.WithClock(clock))
			counter, err := lockout.New(st.AuthnLockouts(), clock)
			if err != nil {
				t.Fatalf("lockout.New: %v", err)
			}
			f := &codeFactor{hooks: &codeHooks{}, counter: counter}
			f.in.Subject, f.in.AuthTime = lockoutSubject, clock.Now()
			build(t, st, clock, f)
			check(t, f)
		})
	}
}

func buildTOTPCode(t *testing.T, st *inmem.Store, clock *lockoutClock, f *codeFactor) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand: %v", err)
	}
	codec, err := totp.NewCodec(key)
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	sealed, err := codec.Seal(secret, []byte(lockoutSubject))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if err := st.TOTPs().Put(context.Background(), &store.TOTPRecord{
		Subject: lockoutSubject, SecretCiphertext: sealed, ConfirmedAt: clock.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	a, err := totp.NewAuthenticator(&totp.Verifier{Clock: clock, Codec: codec}, hookedTOTP{st.TOTPs(), f.hooks})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	f.uncounted, f.counted = a, a.WithLockout(f.counter)
	f.in.Submission = interaction.FormSubmission{Values: map[string]string{totp.CodeFieldName: totp.Code(secret, clock.Now())}}
}

func buildRecoveryCode(t *testing.T, st *inmem.Store, clock *lockoutClock, f *codeFactor) {
	t.Helper()
	verifier := &recovery.Verifier{Clock: clock}
	res, err := verifier.Generate(context.Background(), lockoutSubject)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := st.RecoveryCodes().Put(context.Background(), res.Batch); err != nil {
		t.Fatalf("Put: %v", err)
	}
	a, err := recovery.NewAuthenticator(verifier, hookedRecovery{st.RecoveryCodes(), f.hooks})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	// A spent slot matches nothing, so its replay is an ordinary wrong code.
	f.uncounted, f.counted, f.replayCounts = a, a.WithLockout(f.counter), true
	f.in.Submission = interaction.FormSubmission{Values: map[string]string{recovery.CodeFieldName: res.PlaintextCodes[0]}}
}

func buildEmailCode(t *testing.T, st *inmem.Store, clock *lockoutClock, f *codeFactor) {
	t.Helper()
	st.PutUser(context.Background(), &store.User{Subject: lockoutSubject, Claims: map[string]any{"email": "user@example.test"}})
	var code string
	a, err := emailotp.NewAuthenticator(emailotp.Config{
		Mailer: emailotp.MailerFunc(func(_ context.Context, m emailotp.Message) error { code = m.Code; return nil }),
		Store:  hookedEmailOTP{st.EmailOTPs(), f.hooks}, Users: st.Users(), Clock: clock, SendLatencyPad: -1,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	send := f.in
	send.Submission = interaction.FormSubmission{Values: map[string]string{emailotp.EmailFieldName: "user@example.test"}}
	step, err := a.Continue(context.Background(), send)
	if err != nil || code == "" {
		t.Fatalf("send = (%+v, %v), code delivered: %t", step, err, code != "")
	}
	f.uncounted, f.counted = a, a.WithLockout(f.counter)
	f.in.Scratch = step.Scratch
	f.in.Submission = interaction.FormSubmission{Values: map[string]string{emailotp.CodeFieldName: code}}
}

// TestLockout_RefusedCodeStaysUnspent pins that a correct code refused by a
// lock engaged during its check can still be used.
func TestLockout_RefusedCodeStaysUnspent(t *testing.T) {
	t.Parallel()
	forEachCodeFactor(t, func(t *testing.T, f *codeFactor) {
		t.Helper()
		ctx := context.Background()
		f.hooks.read = func() { f.fail(t, lockout.ThresholdShort-1) }
		if step, err := f.counted.Continue(ctx, f.in); !errors.Is(err, authn.ErrFactorLocked) || step.Result != nil {
			t.Fatalf("Continue under the lock = (%+v, %v), want ErrFactorLocked", step, err)
		}
		if step, err := f.uncounted.Continue(ctx, f.in); err != nil || step.Result == nil {
			t.Errorf("the refused code = (%+v, %v), want it unspent", step, err)
		}
	})
}

// TestLockout_LockWhileSpendingStaysInForce pins that a lock engaged after
// the verdict neither undoes the sign-in nor is lifted by it.
func TestLockout_LockWhileSpendingStaysInForce(t *testing.T) {
	t.Parallel()
	forEachCodeFactor(t, func(t *testing.T, f *codeFactor) {
		t.Helper()
		ctx := context.Background()
		f.hooks.spend = func() { f.fail(t, lockout.ThresholdShort-1) }
		if step, err := f.counted.Continue(ctx, f.in); err != nil || step.Result == nil {
			t.Fatalf("Continue = (%+v, %v), want the sign-in", step, err)
		}
		if err := f.counter.GuardBegin(ctx, lockoutSubject); !errors.Is(err, lockout.ErrLocked) {
			t.Errorf("GuardBegin = %v, want the lock in force", err)
		}
	})
}

// TestLockout_SpentCodeNeverClearsFailures pins that only the request that
// spends a code clears the count, whether the other one follows or overlaps.
func TestLockout_SpentCodeNeverClearsFailures(t *testing.T) {
	t.Parallel()
	const failures = 7
	spend := func(t *testing.T, f *codeFactor) {
		t.Helper()
		if step, err := f.uncounted.Continue(context.Background(), f.in); err != nil || step.Result == nil {
			t.Fatalf("spending the code = (%+v, %v)", step, err)
		}
	}
	refused := func(t *testing.T, f *codeFactor) {
		t.Helper()
		if step, err := f.counted.Continue(context.Background(), f.in); err == nil || step.Result != nil {
			t.Errorf("a spent code = (%+v, %v), want it refused", step, err)
		}
	}
	t.Run("replay", func(t *testing.T) {
		t.Parallel()
		forEachCodeFactor(t, func(t *testing.T, f *codeFactor) {
			t.Helper()
			f.fail(t, failures)
			spend(t, f)
			refused(t, f)
			want := failures
			if f.replayCounts {
				want++
			}
			f.assertFailures(t, want)
		})
	})
	t.Run("overlap", func(t *testing.T) {
		t.Parallel()
		forEachCodeFactor(t, func(t *testing.T, f *codeFactor) {
			t.Helper()
			f.fail(t, failures)
			f.hooks.spend = func() { spend(t, f) }
			refused(t, f)
			f.assertFailures(t, failures)
		})
	})
}

// TestLockout_ConcurrentSubmissionsOfOneCodeSignInOnce runs two real requests
// with the same correct code against the shared counter.
func TestLockout_ConcurrentSubmissionsOfOneCodeSignInOnce(t *testing.T) {
	t.Parallel()
	forEachCodeFactor(t, func(t *testing.T, f *codeFactor) {
		t.Helper()
		var (
			wg      sync.WaitGroup
			mu      sync.Mutex
			signIns int
		)
		for range 2 {
			wg.Go(func() {
				step, err := f.counted.Continue(context.Background(), f.in)
				mu.Lock()
				defer mu.Unlock()
				if err == nil && step.Result != nil {
					signIns++
				}
			})
		}
		wg.Wait()
		if signIns != 1 {
			t.Errorf("sign-ins = %d, want 1", signIns)
		}
	})
}
