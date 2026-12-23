package sessions_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// groupStore fails reads on demand, and can list rows a backend was slow to
// expire.
type groupStore struct {
	store.SessionStore
	findErr, listErr error
	stale            *store.Session
	writes           int
}

func (s *groupStore) Find(ctx context.Context, id string) (*store.Session, error) {
	if s.findErr != nil {
		return nil, s.findErr
	}
	return s.SessionStore.Find(ctx, id)
}

func (s *groupStore) ListByChooserGroup(ctx context.Context, id string) ([]*store.Session, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	rows, err := s.SessionStore.ListByChooserGroup(ctx, id)
	if s.stale != nil {
		rows = append(rows, s.stale)
	}
	return rows, err
}

func (s *groupStore) Save(ctx context.Context, sess *store.Session) error {
	s.writes++
	return s.SessionStore.Save(ctx, sess)
}

func (s *groupStore) Touch(ctx context.Context, id string, expiresAt, updatedAt time.Time) error {
	s.writes++
	return s.SessionStore.Touch(ctx, id, expiresAt, updatedAt)
}

type groupFixture struct {
	mgr           *sessions.Manager
	backing       *groupStore
	first, second sessions.Outcome // second's cookie names second as current
	now           time.Time
}

func newGroupFixture(t *testing.T) groupFixture {
	t.Helper()
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	backing := &groupStore{SessionStore: newSessionStore(t, inmem.WithClock(clockFunc(fixedClock(now))))}
	mgr, err := sessions.NewManager(sessions.Config{Codec: newSessionCodec(t), Store: backing, Clock: fixedClock(now)})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	first := establishFresh(t, mgr, sessions.Login{Subject: "user-a", AuthTime: now}, now)
	second := establishAddAccount(t, mgr, first.Cookie, sessions.Login{Subject: "user-b", AuthTime: now}, now)
	backing.writes = 0
	return groupFixture{mgr: mgr, backing: backing, first: first, second: second, now: now}
}

func (f groupFixture) mustDelete(t *testing.T, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if err := f.backing.Delete(context.Background(), id); err != nil {
			t.Fatalf("Delete(%s): %v", id, err)
		}
	}
}

func sortedIDs(rows []*store.Session) []string {
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	slices.Sort(ids)
	return ids
}

func TestManager_ResolveGroup_ReturnsWhatIsLive(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		gone, want func(groupFixture) []string
	}{
		"all live": {
			gone: func(groupFixture) []string { return nil },
			want: func(f groupFixture) []string { return []string{f.first.SessionID, f.second.SessionID} },
		},
		"current gone, sibling live": {
			gone: func(f groupFixture) []string { return []string{f.second.SessionID} },
			want: func(f groupFixture) []string { return []string{f.first.SessionID} },
		},
		"nothing left": {
			gone: func(f groupFixture) []string { return []string{f.first.SessionID, f.second.SessionID} },
			want: func(groupFixture) []string { return nil },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newGroupFixture(t)
			f.mustDelete(t, tc.gone(f)...)
			current, rows, err := f.mgr.ResolveGroup(context.Background(), f.second.Cookie)
			if err != nil {
				t.Fatalf("ResolveGroup: %v", err)
			}
			want := tc.want(f)
			slices.Sort(want)
			if live := slices.Contains(want, f.second.SessionID); (current != nil) != live ||
				(live && current.ID != f.second.SessionID) {
				t.Errorf("current=%v want the cookie's session: %v", current, live)
			}
			if got := sortedIDs(rows); !slices.Equal(got, want) {
				t.Errorf("rows=%v want %v", got, want)
			}
			if f.backing.writes != 0 {
				t.Errorf("ResolveGroup wrote to the store %d times", f.backing.writes)
			}
		})
	}
}

func TestManager_ResolveGroup_DropsExpiredRows(t *testing.T) {
	t.Parallel()

	f := newGroupFixture(t)
	f.backing.stale = &store.Session{ID: "stale", ChooserGroupID: f.first.ChooserGroupID, ExpiresAt: f.now}
	_, rows, err := f.mgr.ResolveGroup(context.Background(), f.second.Cookie)
	if err != nil {
		t.Fatalf("ResolveGroup: %v", err)
	}
	if ids := sortedIDs(rows); len(ids) != 2 || slices.Contains(ids, "stale") {
		t.Errorf("rows=%v want the two live sessions only", ids)
	}
}

func TestManager_ResolveGroup_RefusesUnusableCookie(t *testing.T) {
	t.Parallel()

	f := newGroupFixture(t)
	foreign := newGroupFixture(t) // sealed under another key
	for name, value := range map[string]string{
		"empty":       "",
		"garbage":     "not-a-cookie",
		"truncated":   f.second.Cookie[1:],
		"foreign key": foreign.second.Cookie,
	} {
		if _, rows, err := f.mgr.ResolveGroup(context.Background(), value); !errors.Is(err, sessions.ErrCookieInvalid) || rows != nil {
			t.Errorf("%s: rows=%v err=%v want ErrCookieInvalid", name, rows, err)
		}
	}

	moved, err := f.backing.Find(context.Background(), f.second.SessionID)
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	moved.ChooserGroupID = "different-group"
	if err := f.backing.Save(context.Background(), moved); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, rows, err := f.mgr.ResolveGroup(context.Background(), f.second.Cookie); !errors.Is(err, sessions.ErrCookieInvalid) || rows != nil {
		t.Errorf("moved session: rows=%v err=%v want ErrCookieInvalid", rows, err)
	}
}

// TestManager_ResolveGroup_ReportsBackendFailure: an outage must not read as
// an empty group or as a bad cookie.
func TestManager_ResolveGroup_ReportsBackendFailure(t *testing.T) {
	t.Parallel()

	for name, arm := range map[string]func(*groupStore){
		"find": func(s *groupStore) { s.findErr = errRowUnavailable },
		"list": func(s *groupStore) { s.listErr = errRowUnavailable },
	} {
		f := newGroupFixture(t)
		arm(f.backing)
		_, rows, err := f.mgr.ResolveGroup(context.Background(), f.second.Cookie)
		if !errors.Is(err, errRowUnavailable) || errors.Is(err, sessions.ErrCookieInvalid) || rows != nil {
			t.Errorf("%s: rows=%v err=%v want the backend error", name, rows, err)
		}
	}
}
