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

// unfilteredSessionStore stands in for a backend whose lookups do not filter
// on expiry: it reports expiresAt, and suffix after the subject, for the row
// named id.
type unfilteredSessionStore struct {
	store.SessionStore
	id        string
	expiresAt time.Time
	suffix    string
}

func (s *unfilteredSessionStore) rewrite(row *store.Session) *store.Session {
	if row == nil || row.ID != s.id {
		return row
	}
	out := *row
	out.ExpiresAt = s.expiresAt
	out.Subject += s.suffix
	return &out
}

func (s *unfilteredSessionStore) Find(ctx context.Context, id string) (*store.Session, error) {
	row, err := s.SessionStore.Find(ctx, id)
	return s.rewrite(row), err
}

func (s *unfilteredSessionStore) ListByChooserGroup(ctx context.Context, id string) ([]*store.Session, error) {
	rows, err := s.SessionStore.ListByChooserGroup(ctx, id)
	out := make([]*store.Session, 0, len(rows))
	for _, row := range rows {
		out = append(out, s.rewrite(row))
	}
	return out, err
}

// TestManager_JudgesStoredSessionItself pins that every read path refuses a
// session past its lifetime, without one, or of a subject no sign-in accepts,
// even when the store returns it. A logout still reaches the last kind.
func TestManager_JudgesStoredSessionItself(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	// alive and stale share a chooser group; stale is the row the store
	// reports with the rewritten expiry.
	type fixture struct {
		mgr          *sessions.Manager
		alive, stale sessions.Outcome
		suffix       string
	}
	expired := func(err error) bool { return errors.Is(err, sessions.ErrCurrentSessionExpired) }

	const forLogout = "ResolveGroup"
	paths := []struct {
		name    string
		refused func(t *testing.T, f fixture) bool
	}{
		{"Resolve", func(_ *testing.T, f fixture) bool {
			_, err := f.mgr.Resolve(ctx, f.stale.Cookie)
			return expired(err)
		}},
		{"ResolveSibling", func(t *testing.T, f fixture) bool {
			active, err := f.mgr.Resolve(ctx, f.alive.Cookie)
			if err != nil {
				t.Fatalf("Resolve alive: %v", err)
			}
			_, err = f.mgr.ResolveSibling(ctx, active, f.stale.SessionID)
			return expired(err)
		}},
		{"Touch", func(_ *testing.T, f fixture) bool {
			return expired(f.mgr.Touch(ctx, f.stale.SessionID))
		}},
		{"Rotate", func(_ *testing.T, f fixture) bool {
			_, err := f.mgr.Rotate(ctx, f.stale.SessionID)
			return expired(err)
		}},
		{"Switch", func(_ *testing.T, f fixture) bool {
			_, err := f.mgr.Switch(ctx, f.stale.ChooserGroupID, f.stale.SessionID)
			return expired(err)
		}},
		{"AuthContext", func(_ *testing.T, f fixture) bool {
			_, err := f.mgr.AuthContext(ctx, f.stale.ChooserGroupID, f.stale.SessionID)
			return expired(err)
		}},
		{"chooser selection", func(_ *testing.T, f fixture) bool {
			_, err := f.mgr.PlanEstablishment(ctx, sessions.EstablishPlan{
				Login:                    sessions.Login{Subject: "stale" + f.suffix},
				ChooserGroupID:           f.stale.ChooserGroupID,
				ChooserSelectedSessionID: f.stale.SessionID,
				Now:                      now,
			})
			return expired(err)
		}},
		{"Establish switch", func(_ *testing.T, f fixture) bool {
			_, err := f.mgr.Establish(ctx, sessions.Establishment{
				Mode: sessions.EstablishSwitch,
				Record: store.Session{
					ID: f.stale.SessionID, Subject: "stale" + f.suffix, AuthTime: now,
					ChooserGroupID: f.stale.ChooserGroupID, CreatedAt: now, UpdatedAt: now,
				},
			})
			return errors.Is(err, store.ErrNotFound)
		}},
		{"Accounts", func(t *testing.T, f fixture) bool {
			accounts, err := f.mgr.Accounts(ctx, f.stale.ChooserGroupID)
			if err != nil {
				t.Fatalf("Accounts: %v", err)
			}
			return !slices.ContainsFunc(accounts, func(a sessions.Account) bool {
				return a.SessionID == f.stale.SessionID
			})
		}},
		{"Remove rebind", func(t *testing.T, f fixture) bool {
			out, err := f.mgr.Remove(ctx, f.alive.ChooserGroupID, f.alive.SessionID, f.alive.SessionID)
			if err != nil {
				t.Fatalf("Remove: %v", err)
			}
			return out.Cookie == "" && len(out.Remaining) == 0
		}},
		{forLogout, func(t *testing.T, f fixture) bool {
			_, rows, err := f.mgr.ResolveGroup(ctx, f.alive.Cookie)
			if err != nil {
				t.Fatalf("ResolveGroup: %v", err)
			}
			return len(rows) == 1 && rows[0].ID == f.alive.SessionID
		}},
	}

	for _, stored := range []struct {
		name      string
		expiresAt time.Time
		suffix    string
		refused   bool
	}{
		{"zero", time.Time{}, "", true},
		{"past", now.Add(-time.Second), "", true},
		{"at the instant", now, "", true},
		{"future", now.Add(time.Second), "", false},
		{"subject with outer space", now.Add(time.Second), " ", true},
		{"subject with a NUL", now.Add(time.Second), "\x00", true},
		{"subject that is not UTF-8", now.Add(time.Second), "\xff", true},
	} {
		for _, path := range paths {
			t.Run(stored.name+"/"+path.name, func(t *testing.T) {
				t.Parallel()

				backing := &unfilteredSessionStore{
					SessionStore: newSessionStore(t, inmem.WithClock(clockFunc(fixedClock(now)))),
				}
				mgr, err := sessions.NewManager(sessions.Config{
					Codec: newSessionCodec(t), Store: backing, Clock: fixedClock(now),
				})
				if err != nil {
					t.Fatalf("NewManager: %v", err)
				}
				f := fixture{mgr: mgr, suffix: stored.suffix}
				f.alive = establishFresh(t, mgr, sessions.Login{Subject: "alive", AuthTime: now}, now)
				f.stale = establishAddAccount(t, mgr, f.alive.Cookie, sessions.Login{Subject: "stale", AuthTime: now}, now)
				backing.id, backing.expiresAt = f.stale.SessionID, stored.expiresAt
				backing.suffix = stored.suffix

				want := stored.refused
				if path.name == forLogout && stored.suffix != "" {
					want = false
				}
				if got := path.refused(t, f); got != want {
					t.Fatalf("refused=%v want %v", got, want)
				}
			})
		}
	}
}

// TestManager_SnapshotGroupKeepsExpiredRows pins that a logout still reaches
// a row the read paths refuse.
func TestManager_SnapshotGroupKeepsExpiredRows(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	backing := &unfilteredSessionStore{
		SessionStore: newSessionStore(t, inmem.WithClock(clockFunc(fixedClock(now)))),
	}
	mgr, err := sessions.NewManager(sessions.Config{
		Codec: newSessionCodec(t), Store: backing, Clock: fixedClock(now),
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	out := establishFresh(t, mgr, sessions.Login{Subject: "user", AuthTime: now}, now)
	backing.id = out.SessionID

	rows, err := mgr.SnapshotGroup(context.Background(), out.ChooserGroupID)
	if err != nil {
		t.Fatalf("SnapshotGroup: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != out.SessionID {
		t.Fatalf("rows=%v want the expired row", rows)
	}
}
