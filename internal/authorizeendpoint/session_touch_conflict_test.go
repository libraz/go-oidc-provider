package authorizeendpoint_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

type sessionWrite func(ctx context.Context, inner store.SessionStore, id string) error

// touchConflictStore answers every session Touch with fault once armed, after
// the write of another request.
type touchConflictStore struct {
	*inmem.Store
	armed *atomic.Bool
	write sessionWrite
	fault error
}

func (s touchConflictStore) Sessions() store.SessionStore {
	return touchConflictSessions{s.Store.Sessions(), s}
}

type touchConflictSessions struct {
	store.SessionStore
	in touchConflictStore
}

func (s touchConflictSessions) Touch(ctx context.Context, id string, expiresAt, updatedAt time.Time) error {
	if !s.in.armed.Load() {
		return s.SessionStore.Touch(ctx, id, expiresAt, updatedAt)
	}
	if err := s.in.write(ctx, s.SessionStore, id); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return s.in.fault
}

// Requests of one browser write its session at the same time. The one that
// loses is answered from the session as the other left it, not with a fault.
func TestEndToEnd_SessionTouchConflict(t *testing.T) {
	t.Parallel()
	const subject = "user-1"
	rewrite := func(change func(*store.Session)) sessionWrite {
		return func(ctx context.Context, inner store.SessionStore, id string) error {
			sess, err := inner.Find(ctx, id)
			if err != nil {
				return err
			}
			changed := *sess
			change(&changed)
			return inner.Save(ctx, &changed)
		}
	}
	extended := rewrite(func(s *store.Session) { s.ExpiresAt = s.ExpiresAt.Add(time.Minute) })
	older := rewrite(func(s *store.Session) { s.AuthTime = s.AuthTime.Add(-time.Hour) })
	ended := func(ctx context.Context, inner store.SessionStore, id string) error { return inner.Delete(ctx, id) }
	for name, tc := range map[string]struct {
		prompt string
		write  sessionWrite
		fault  error
		want   string // error on the redirect, a code when empty
	}{
		"silent, session extended":            {"none", extended, store.ErrConflict, ""},
		"silent, authentication older":        {"none", older, store.ErrConflict, "login_required"},
		"silent, session ended":               {"none", ended, store.ErrConflict, "login_required"},
		"silent, store down":                  {"none", extended, errors.New("session store down"), "server_error"},
		"consent answered, session extended":  {"consent", extended, store.ErrConflict, ""},
		"consent answered, session rewritten": {"consent", older, store.ErrConflict, "login_required"},
		"consent answered, session ended":     {"consent", ended, store.ErrConflict, "login_required"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mem, armed, log := inmem.New(), &atomic.Bool{}, &syncBuffer{}
			f := newE2EFlow(t, "rp-touch-conflict", testkit.WithOptions(
				op.WithStore(touchConflictStore{mem, armed, tc.write, tc.fault}), op.WithUserStore(mem.Users()),
				op.WithLogger(slog.New(slog.NewTextHandler(log, nil))),
			))
			if err := mem.RegisterClient(t.Context(), f.rp); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			mem.PutUser(t.Context(), &store.User{Subject: subject})
			f.tk.Store = mem
			f.completeLogin(t, f.authorize(t, f.values()), subject)

			values := f.values()
			values.Set("prompt", tc.prompt)
			values.Set("max_age", "600")
			armed.Store(tc.prompt == "none")
			location := f.authorize(t, values)
			if tc.prompt == "consent" {
				page := f.interactionURL(location)
				step, csrf := f.submitSubject(t, page, subject)
				defer step.Body.Close()
				armed.Store(true)
				resp := completeConsentIfPrompted(t, f.client, page, f.tk.Issuer, csrf, step)
				defer resp.Body.Close()
				var err error
				if location, err = resp.Location(); err != nil {
					t.Fatalf("status = %d without a Location: %v", resp.StatusCode, err)
				}
			}
			answer := location.Query()
			if answer.Get("error") != tc.want || (answer.Get("code") == "") != (tc.want != "") {
				t.Errorf("answer = %v, want error %q", answer, tc.want)
			}
			if fault := strings.Contains(log.String(), "level=ERROR"); fault != (tc.want == "server_error") {
				t.Errorf("fault logged = %t with answer %v: %s", fault, answer, log.String())
			}
		})
	}
}
