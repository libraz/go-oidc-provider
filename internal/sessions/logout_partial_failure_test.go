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

var errRowUnavailable = errors.New("row unavailable")

// failingDeleteStore refuses to delete one session.
type failingDeleteStore struct {
	store.SessionStore
	failID string
}

func (s *failingDeleteStore) Delete(ctx context.Context, id string) error {
	if id == s.failID {
		return errRowUnavailable
	}
	return s.SessionStore.Delete(ctx, id)
}

// TestManager_LogoutAllSnapshot_NamesFailedRows pins that a partial failure
// tells the caller which sessions are still live and retires the others.
func TestManager_LogoutAllSnapshot_NamesFailedRows(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return t0 }
	backing := &failingDeleteStore{SessionStore: newSessionStore(t, inmem.WithClock(clockFunc(clock)))}
	mgr, err := sessions.NewManager(sessions.Config{Codec: newSessionCodec(t), Store: backing, Clock: clock})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ctx := context.Background()
	first := establishFresh(t, mgr, sessions.Login{Subject: "user-a", AuthTime: t0}, t0)
	second := establishAddAccount(t, mgr, first.Cookie, sessions.Login{Subject: "user-b", AuthTime: t0}, t0)
	snapshot, err := mgr.SnapshotGroup(ctx, first.ChooserGroupID)
	if err != nil {
		t.Fatalf("SnapshotGroup: %v", err)
	}
	backing.failID = first.SessionID

	err = mgr.LogoutAllSnapshot(ctx, snapshot)
	var partial *sessions.SnapshotLogoutError
	if !errors.As(err, &partial) || !errors.Is(err, errRowUnavailable) {
		t.Fatalf("err=%v want a SnapshotLogoutError wrapping the backend error", err)
	}
	if !slices.Equal(partial.FailedSessionIDs, []string{first.SessionID}) {
		t.Errorf("FailedSessionIDs=%v want [%s]", partial.FailedSessionIDs, first.SessionID)
	}
	if _, err := backing.Find(ctx, second.SessionID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deletable session still present: err=%v", err)
	}
}
