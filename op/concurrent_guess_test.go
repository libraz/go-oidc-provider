package op_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	authnemailotp "github.com/libraz/go-oidc-provider/internal/authn/emailotp"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	authnpassword "github.com/libraz/go-oidc-provider/internal/authn/password"
	authnrecovery "github.com/libraz/go-oidc-provider/internal/authn/recovery"
	authntotp "github.com/libraz/go-oidc-provider/internal/authn/totp"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/recoverykit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// gatedLockouts holds the first reads after arm until that many have
// arrived, so every submission passes the lock check before any of them has
// recorded a failure.
type gatedLockouts struct {
	store.AuthnLockoutStore
	waiting atomic.Int64
	open    chan struct{}
}

func (g *gatedLockouts) arm(n int) {
	g.open = make(chan struct{})
	g.waiting.Store(int64(n))
}

func (g *gatedLockouts) Get(ctx context.Context, subject string) (*store.AuthnLockoutRecord, error) {
	switch left := g.waiting.Add(-1); {
	case left == 0:
		close(g.open)
	case left > 0:
		<-g.open
	}
	return g.AuthnLockoutStore.Get(ctx, subject)
}

type discardMail struct{}

func (discardMail) Send(context.Context, string, string) error { return nil }

// TestConcurrentGuesses_LockoutCounterIsTheBound submits wrong guesses at
// one interaction, all reading the lockout record before the first is
// counted. The interaction's own counter sees only the submission that saved
// its state; the lockout store admits the threshold and refuses the rest.
func TestConcurrentGuesses_LockoutCounterIsTheBound(t *testing.T) {
	t.Parallel()
	const guesses = 2 * lockout.ThresholdShort

	for name, tc := range map[string]struct {
		step   func(f *ucFixture) op.Step
		toStep func(f *ucFixture, p ucPage) ucPage
		wrong  func(f *ucFixture, i int) map[string]string
	}{
		"password": {
			wrong: func(_ *ucFixture, i int) map[string]string {
				v := ucCredentials()
				v[authnpassword.PasswordFieldName] = fmt.Sprintf("wrong-%d", i)
				return v
			},
		},
		"totp": {
			step: func(f *ucFixture) op.Step { f.enrollTOTP(); return f.totpStep() },
			wrong: func(f *ucFixture, _ int) map[string]string {
				return map[string]string{authntotp.CodeFieldName: wrongDigits(f.totpCode()[authntotp.CodeFieldName])}
			},
		},
		"email code": {
			step: func(f *ucFixture) op.Step {
				return op.StepEmailOTP{Store: f.st.EmailOTPs(), Sender: discardMail{}, Users: f.st.Users(), SendLatencyPad: time.Millisecond}
			},
			toStep: func(f *ucFixture, p ucPage) ucPage {
				return f.answer(p, map[string]string{authnemailotp.EmailFieldName: "user@example.test"})
			},
			wrong: func(_ *ucFixture, i int) map[string]string {
				return map[string]string{authnemailotp.CodeFieldName: fmt.Sprintf("%06d", i)}
			},
		},
		"recovery code": {
			step: func(f *ucFixture) op.Step {
				res, err := recoverykit.Generate(context.Background(), ucSubject)
				if err != nil {
					f.t.Fatalf("recoverykit.Generate: %v", err)
				}
				if err := f.st.RecoveryCodes().Put(context.Background(), res.Batch); err != nil {
					f.t.Fatalf("RecoveryCodes.Put: %v", err)
				}
				return op.StepRecoveryCode{Store: f.st.RecoveryCodes()}
			},
			wrong: func(*ucFixture, int) map[string]string {
				return map[string]string{authnrecovery.CodeFieldName: "AAAA-AAAA-AAAA"}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			gate := &gatedLockouts{}
			f := newUCFixture(t, ucJSONDriver, func(f *ucFixture) op.LoginFlow {
				gate.AuthnLockoutStore = f.st.AuthnLockouts()
				flow := op.LoginFlow{Primary: f.passwordStep()}
				if tc.step != nil {
					flow.Rules = []op.Rule{op.RuleAlways(tc.step(f))}
				}
				return flow
			}, op.WithAuthnLockoutStore(gate))
			hash, err := op.HashPassword(ucPassword)
			if err != nil {
				t.Fatalf("HashPassword: %v", err)
			}
			f.st.PutUserWithPassword(context.Background(), &store.User{
				Subject: ucSubject, Claims: map[string]any{"email": "user@example.test"},
			}, ucUsername, hash)

			p := f.open(ucClient)
			if tc.step != nil {
				p = f.answer(p, ucCredentials())
			}
			if tc.toStep != nil {
				p = tc.toStep(f, p)
			}
			gate.arm(guesses)
			answers := f.postConcurrently(p, guesses, func(i int) map[string]string { return tc.wrong(f, i) })

			seen := f.interactionFailures(p)
			counted := f.failedCount()
			t.Logf("submitted %d: interaction counter %d, lockout counter %d, answers %v", guesses, seen, counted, answers)
			if counted != lockout.ThresholdShort {
				t.Errorf("lockout counter = %d after %d wrong guesses, want %d", counted, guesses, lockout.ThresholdShort)
			}
			if seen >= lockout.ThresholdShort {
				t.Errorf("interaction counter = %d; the submissions did not overlap", seen)
			}

			f.newBrowser()
			resp := f.post(f.open(ucClient), ucCredentials())
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if !strings.Contains(string(body), `"code":"credentials_rejected"`) {
				t.Errorf("the right password after the burst: status %d %s, want it refused", resp.StatusCode, body)
			}
		})
	}
}

// heldSwaps blocks every counter write after arm and announces its arrival.
type heldSwaps struct {
	store.AuthnLockoutStore
	arrived chan struct{}
	release chan struct{}
}

func (h *heldSwaps) CompareAndSwap(ctx context.Context, v uint64, next *store.AuthnLockoutRecord) (bool, error) {
	if h.release != nil {
		select {
		case h.arrived <- struct{}{}:
			<-h.release
		case <-h.release:
		}
	}
	return h.AuthnLockoutStore.CompareAndSwap(ctx, v, next)
}

// TestConcurrentGuesses_NoAnswerBeforeTheGuessIsCounted submits the right
// password while the writes counting twice the threshold of wrong ones are
// still pending. Answering it then would let a burst outrun a slow store.
func TestConcurrentGuesses_NoAnswerBeforeTheGuessIsCounted(t *testing.T) {
	t.Parallel()
	const wrong = 2 * lockout.ThresholdShort
	held := &heldSwaps{}
	f := newUCFixture(t, ucJSONDriver, func(f *ucFixture) op.LoginFlow {
		held.AuthnLockoutStore = f.st.AuthnLockouts()
		return op.LoginFlow{Primary: f.passwordStep()}
	}, op.WithAuthnLockoutStore(held))
	hash, err := op.HashPassword(ucPassword)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	f.st.PutUserWithPassword(context.Background(), &store.User{Subject: ucSubject}, ucUsername, hash)

	p := f.open(ucClient)
	held.arrived, held.release = make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		f.postConcurrently(p, wrong, func(int) map[string]string {
			v := ucCredentials()
			v[authnpassword.PasswordFieldName] = "wrong"
			return v
		})
	})
	for range wrong {
		<-held.arrived
	}
	answered := make(chan struct{})
	wg.Go(func() {
		defer close(answered)
		f.postConcurrently(p, 1, func(int) map[string]string { return ucCredentials() })
	})
	select {
	case <-answered:
		t.Errorf("the right password was answered with %d wrong guesses still uncounted", wrong)
	case <-held.arrived:
	}
	close(held.release)
	wg.Wait()
}

// wrongDigits returns a code of the same length that differs in every digit.
func wrongDigits(code string) string {
	return strings.Map(func(r rune) rune { return '0' + (r-'0'+5)%10 }, code)
}

// postConcurrently submits n guesses against p at once and returns how many
// answers each status got.
func (f *ucFixture) postConcurrently(p ucPage, n int, values func(i int) map[string]string) map[int]int {
	f.t.Helper()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		statuses = map[int]int{}
	)
	for i := range n {
		raw, err := json.Marshal(map[string]any{"state_ref": p.env["state_ref"], "values": values(i)})
		if err != nil {
			f.t.Fatalf("marshal: %v", err)
		}
		wg.Go(func() {
			req, err := http.NewRequestWithContext(f.t.Context(), http.MethodPost, p.target, bytes.NewReader(raw))
			if err != nil {
				f.t.Errorf("NewRequest: %v", err)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Origin", testkit.DefaultIssuer)
			req.Header.Set("X-CSRF-Token", p.csrf)
			req.AddCookie(&http.Cookie{Name: "__Host-oidc_csrf", Value: p.csrf})
			resp, err := f.cl.Do(req)
			if err != nil {
				f.t.Errorf("POST: %v", err)
				return
			}
			_ = resp.Body.Close()
			mu.Lock()
			defer mu.Unlock()
			statuses[resp.StatusCode]++
		})
	}
	wg.Wait()
	return statuses
}

// interactionFailures reads the failure counter of p's interaction.
func (f *ucFixture) interactionFailures(p ucPage) int {
	f.t.Helper()
	rec, err := f.st.Interactions().Find(context.Background(), path.Base(p.target))
	if err != nil {
		f.t.Fatalf("Interactions.Find: %v", err)
	}
	state, err := authorize.UnmarshalState(rec.RawState)
	if err != nil {
		f.t.Fatalf("UnmarshalState: %v", err)
	}
	var st authn.State
	if err := json.Unmarshal(state.Authn, &st); err != nil {
		f.t.Fatalf("decode authn state: %v", err)
	}
	return st.LastFailures
}
