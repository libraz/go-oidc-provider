package sessions_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// mixedGroups lists the sessions of every group for any group asked for.
type mixedGroups struct {
	store.SessionStore
	groups *[]string
}

func (s mixedGroups) ListByChooserGroup(ctx context.Context, _ string) ([]*store.Session, error) {
	var out []*store.Session
	for _, g := range *s.groups {
		rows, err := s.SessionStore.ListByChooserGroup(ctx, g)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// TestManager_SessionOfAnotherGroupIsNotInTheGroup reads a chooser group over
// a store that lists the session of another group with it.
func TestManager_SessionOfAnotherGroupIsNotInTheGroup(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	clock := fixedClock(now)
	st := mixedGroups{newSessionStore(t, inmem.WithClock(clockFunc(clock))), new([]string)}
	mgr, err := sessions.NewManager(sessions.Config{Codec: newSessionCodec(t), Store: st, Clock: clock})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	other := establishFresh(t, mgr, sessions.Login{Subject: "user-b", AuthTime: now}, now)
	first := establishFresh(t, mgr, sessions.Login{Subject: "user-a", AuthTime: now}, now)
	second := establishAddAccount(t, mgr, first.Cookie, sessions.Login{Subject: "user-c", AuthTime: now}, now)
	*st.groups = []string{other.ChooserGroupID, first.ChooserGroupID}
	want := []string{first.SessionID, second.SessionID}
	slices.Sort(want)
	requireIDs := func(what string, got []string, err error) {
		t.Helper()
		slices.Sort(got)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s = %s, %v; want %s", what, strings.Join(got, " "), err, strings.Join(want, " "))
		}
	}

	accounts, err := mgr.Accounts(t.Context(), first.ChooserGroupID)
	ids := make([]string, 0, len(accounts))
	for _, a := range accounts {
		ids = append(ids, a.SessionID)
	}
	requireIDs("Accounts", ids, err)

	rows, err := mgr.SnapshotGroup(t.Context(), first.ChooserGroupID)
	requireIDs("SnapshotGroup", sessionIDsOf(rows), err)
	_, rows, err = mgr.ResolveGroup(t.Context(), second.Cookie)
	requireIDs("ResolveGroup", sessionIDsOf(rows), err)

	want = []string{first.SessionID}
	removed, err := mgr.Remove(t.Context(), first.ChooserGroupID, second.SessionID, second.SessionID)
	requireIDs("Remove", removed.Remaining, err)
	if removed.CurrentSessionID != first.SessionID {
		t.Errorf("Remove rebound the cookie to %s, want %s", removed.CurrentSessionID, first.SessionID)
	}
}

func sessionIDsOf(rows []*store.Session) []string {
	out := make([]string, 0, len(rows))
	for _, s := range rows {
		out = append(out, s.ID)
	}
	return out
}
