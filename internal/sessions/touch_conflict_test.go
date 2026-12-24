package sessions_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// conflictingTouch answers Touch with fault after another request wrote the
// session: write is what that one did.
type conflictingTouch struct {
	store.SessionStore
	fault error
	write func(ctx context.Context, inner store.SessionStore, id string) error
}

func (s *conflictingTouch) Touch(ctx context.Context, id string, expiresAt, updatedAt time.Time) error {
	if s.fault == nil {
		return s.SessionStore.Touch(ctx, id, expiresAt, updatedAt)
	}
	if err := s.write(ctx, s.SessionStore, id); err != nil {
		return err
	}
	return s.fault
}

// A conflict says that another request has just written the session. The caller
// goes on with what that one left, never with the record read before it.
func TestManager_TouchConflict(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	errDown := errors.New("session store down")
	rewrite := func(change func(*store.Session)) func(context.Context, store.SessionStore, string) error {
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
	extended, stepped := now.Add(3*time.Hour), now.Add(-time.Hour)
	states := map[string]struct {
		fault error
		write func(context.Context, store.SessionStore, string) error
		want  error
	}{
		"extended meanwhile": {store.ErrConflict, rewrite(func(s *store.Session) { s.ExpiresAt = extended }), nil},
		"written meanwhile": {store.ErrConflict, rewrite(func(s *store.Session) {
			s.ExpiresAt, s.AuthTime, s.ACR = extended, stepped, "urn:example:other"
		}), nil},
		"ended meanwhile": {store.ErrConflict, func(ctx context.Context, inner store.SessionStore, id string) error {
			return inner.Delete(ctx, id)
		}, sessions.ErrCurrentSessionExpired},
		"expired meanwhile": {store.ErrConflict, rewrite(func(s *store.Session) { s.ExpiresAt = now }), sessions.ErrCurrentSessionExpired},
		"moved to another chooser group": {
			store.ErrConflict,
			rewrite(func(s *store.Session) { s.ChooserGroupID = "other" }), sessions.ErrCookieInvalid,
		},
		"store down": {errDown, func(context.Context, store.SessionStore, string) error { return nil }, errDown},
	}
	calls := map[string]func(context.Context, *sessions.Manager, *sessions.Active) (*store.Session, error){
		"TouchAndReissue": func(ctx context.Context, m *sessions.Manager, a *sessions.Active) (*store.Session, error) {
			out, err := m.TouchAndReissue(ctx, a)
			return out.Session, err
		},
		"Touch": func(ctx context.Context, m *sessions.Manager, a *sessions.Active) (*store.Session, error) {
			if err := m.Touch(ctx, a.Session.ID); err != nil {
				return nil, err
			}
			out, err := m.TouchAndReissue(ctx, a)
			if errors.Is(err, sessions.ErrCurrentSessionExpired) {
				return nil, errors.New("Touch reported an ended session as live")
			}
			return out.Session, err
		},
		"ResolveSibling": func(ctx context.Context, m *sessions.Manager, a *sessions.Active) (*store.Session, error) {
			out, err := m.ResolveSibling(ctx, a, a.Session.ID)
			if err != nil {
				return nil, err
			}
			return out.Session, nil
		},
	}
	for state, tc := range states {
		for name, call := range calls {
			t.Run(name+"/"+state, func(t *testing.T) {
				t.Parallel()
				ctx := t.Context()
				clock := fixedClock(now)
				backing := &conflictingTouch{SessionStore: newSessionStore(t, inmem.WithClock(clockFunc(clock))), write: tc.write}
				mgr, err := sessions.NewManager(sessions.Config{Codec: newSessionCodec(t), Store: backing, Clock: clock})
				if err != nil {
					t.Fatalf("NewManager: %v", err)
				}
				login := sessions.Login{Subject: "user-1", AuthTime: now, ACR: "urn:example:first", AMR: []string{"pwd"}}
				active, err := mgr.Resolve(ctx, establishFresh(t, mgr, login, now).Cookie)
				if err != nil {
					t.Fatalf("Resolve: %v", err)
				}
				id := active.Session.ID
				backing.fault = tc.fault
				got, err := call(ctx, mgr, active)
				if !errors.Is(err, tc.want) || errors.Is(err, store.ErrConflict) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				if tc.want != nil {
					return
				}
				stored, err := backing.Find(ctx, id)
				if err != nil {
					t.Fatalf("Find: %v", err)
				}
				if got == nil || got.ACR != stored.ACR || !got.AuthTime.Equal(stored.AuthTime) || !got.ExpiresAt.Equal(extended) {
					t.Errorf("session = %+v, want the stored one %+v", got, stored)
				}
			})
		}
	}
}
