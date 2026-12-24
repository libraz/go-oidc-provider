package authorizeendpoint_test

import (
	"context"
	"net/http/cookiejar"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const parallelTouches = 8

// touchRounds lets session touches meet in rounds of parallelTouches. As on a
// store with optimistic locking, one of a round writes and the others conflict.
type touchRounds struct {
	mu        sync.Mutex
	armed     bool
	waiting   int
	written   chan struct{}
	conflicts int
}

type touchRoundStore struct {
	*inmem.Store
	rounds *touchRounds
}

func (s touchRoundStore) Sessions() store.SessionStore {
	return touchRoundSessions{s.Store.Sessions(), s.rounds}
}

type touchRoundSessions struct {
	store.SessionStore
	rounds *touchRounds
}

func (s touchRoundSessions) Touch(ctx context.Context, id string, expiresAt, updatedAt time.Time) error {
	r := s.rounds
	r.mu.Lock()
	if !r.armed {
		r.mu.Unlock()
		return s.SessionStore.Touch(ctx, id, expiresAt, updatedAt)
	}
	if r.waiting++; r.waiting == parallelTouches {
		defer r.mu.Unlock()
		err := s.SessionStore.Touch(ctx, id, expiresAt, updatedAt)
		close(r.written)
		r.waiting, r.written = 0, make(chan struct{})
		return err
	}
	written := r.written
	r.conflicts++
	r.mu.Unlock()
	select {
	case <-written:
		return store.ErrConflict
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Extending the lifetime of a session is no change to the sign-in: of parallel
// requests on one session, those that lose the touch get their code as well.
func TestEndToEnd_ParallelRequestsOnOneSession(t *testing.T) {
	t.Parallel()
	const subject = "user-1"
	for _, prompt := range []string{"none", "consent"} {
		t.Run(prompt, func(t *testing.T) {
			t.Parallel()
			mem, rounds := inmem.New(), &touchRounds{written: make(chan struct{})}
			f := newE2EFlow(t, "rp-touch-parallel", testkit.WithOptions(
				op.WithStore(touchRoundStore{mem, rounds}), op.WithUserStore(mem.Users()),
			))
			if err := mem.RegisterClient(t.Context(), f.rp); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			mem.PutUser(t.Context(), &store.User{Subject: subject})
			f.tk.Store = mem
			f.completeLogin(t, f.authorize(t, f.values()), subject)

			values := f.values()
			values.Set("prompt", prompt)
			values.Set("max_age", "600")
			finish := make([]func() *url.URL, parallelTouches)
			for i := range finish {
				finish[i] = func() *url.URL { return f.authorize(t, values) }
				if prompt == "consent" {
					finish[i] = f.answeredConsent(t, values, subject)
				}
			}
			rounds.mu.Lock()
			rounds.armed = true
			rounds.mu.Unlock()

			answers := make([]url.Values, parallelTouches)
			var wg sync.WaitGroup
			for i := range finish {
				wg.Go(func() {
					if location := finish[i](); location != nil {
						answers[i] = location.Query()
					}
				})
			}
			wg.Wait()
			for i, answer := range answers {
				if answer.Get("code") == "" {
					t.Errorf("request %d: answer = %v, want a code", i, answer)
				}
			}
			if rounds.conflicts < parallelTouches-1 {
				t.Errorf("conflicts = %d, want at least %d", rounds.conflicts, parallelTouches-1)
			}
		})
	}
}

// answeredConsent brings a tab of f's browser to the consent page and returns
// the submission of that page. The tab keeps its cookies apart from the others.
func (f *e2eFlow) answeredConsent(t *testing.T, values url.Values, subject string) func() *url.URL {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	origin, err := url.Parse(f.tk.Server.URL)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	jar.SetCookies(origin, f.client.Jar.Cookies(origin))
	tab := *f
	tab.client = f.tk.HTTPClient(jar)
	page := tab.interactionURL(tab.authorize(t, values))
	step, csrf := tab.submitSubject(t, page, subject)
	t.Cleanup(func() { _ = step.Body.Close() })
	return func() *url.URL {
		resp := completeConsentIfPrompted(t, tab.client, page, tab.tk.Issuer, csrf, step)
		defer resp.Body.Close()
		location, err := resp.Location()
		if err != nil {
			t.Errorf("status = %d without a Location: %v", resp.StatusCode, err)
			return nil
		}
		return location
	}
}
