package sessions_test

import (
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// A stored session whose subject no sign-in accepts any more does not sign
// that subject in.
func TestManager_ResolveRefusesUnusableSubject(t *testing.T) {
	t.Parallel()
	for name, subject := range map[string]string{
		"trailing space": "user-1 ",
		"too long":       strings.Repeat("s", 256),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertResolveRefuses(t, subject)
		})
	}
}

func assertResolveRefuses(t *testing.T, subject string) {
	t.Helper()
	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	codec := newSessionCodec(t)
	st := newSessionStore(t, inmem.WithClock(clockFunc(clock)))
	manager, err := sessions.NewManager(sessions.Config{Codec: codec, Store: st, Clock: clock})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := st.Save(t.Context(), &store.Session{
		ID: "s", Subject: subject, ChooserGroupID: "g",
		AuthTime: now, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	value, err := codec.Encode(sessions.Payload{ChooserGroupID: "g", CurrentSessionID: "s", IssuedAt: now.Unix()})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if active, err := manager.Resolve(t.Context(), value); err == nil {
		t.Errorf("Resolve returned a live session for subject %q", active.Session.Subject)
	}
}
