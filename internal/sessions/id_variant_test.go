package sessions_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// foldingSessions finds and deletes the record of id under its ID in any case.
type foldingSessions struct {
	store.SessionStore
	id *string
}

func (s foldingSessions) Find(ctx context.Context, id string) (*store.Session, error) {
	return s.SessionStore.Find(ctx, s.fold(id))
}

func (s foldingSessions) Delete(ctx context.Context, id string) error {
	return s.SessionStore.Delete(ctx, s.fold(id))
}

func (s foldingSessions) fold(id string) string {
	if strings.EqualFold(id, *s.id) {
		return *s.id
	}
	return id
}

// TestManager_SessionIDInAnotherCaseIsNotFound picks a session of the group by
// its ID in another case, over a store that takes it for the stored one.
func TestManager_SessionIDInAnotherCaseIsNotFound(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	st := foldingSessions{newSessionStore(t, inmem.WithClock(clockFunc(clock))), new(string)}
	mgr, err := sessions.NewManager(sessions.Config{Codec: newSessionCodec(t), Store: st, Clock: clock})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	out := establishFresh(t, mgr, sessions.Login{Subject: "user-a", AuthTime: now}, now)
	*st.id = out.SessionID
	variant := strings.ToUpper(out.SessionID)

	if _, err := mgr.Switch(t.Context(), out.ChooserGroupID, variant); !errors.Is(err, sessions.ErrCurrentSessionExpired) {
		t.Errorf("Switch(variant) = %v, want ErrCurrentSessionExpired", err)
	}
	if _, err := mgr.AuthContext(t.Context(), out.ChooserGroupID, variant); !errors.Is(err, sessions.ErrCurrentSessionExpired) {
		t.Errorf("AuthContext(variant) = %v, want ErrCurrentSessionExpired", err)
	}
	if _, err := mgr.Remove(t.Context(), out.ChooserGroupID, variant, variant); err == nil || errors.Is(err, store.ErrNotFound) {
		t.Errorf("Remove(variant) = %v, want a store fault", err)
	}
	if _, err := mgr.Switch(t.Context(), out.ChooserGroupID, out.SessionID); err != nil {
		t.Errorf("Switch = %v", err)
	}
}
