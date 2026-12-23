package sessions_test

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/libraz/go-oidc-provider/internal/sessions"
)

// No session exists under an id that no store can hold. PostgreSQL refuses
// even the lookup of some, so the answer must not depend on the store.
func TestManager_UnstorableSessionIDIsNotFound(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	for name, id := range map[string]string{
		"NUL":           "a\x00b",
		"invalid UTF-8": "a\xffb",
		"too long":      strings.Repeat("s", 256),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			codec := newSessionCodec(t)
			st := &groupStore{SessionStore: newSessionStore(t), findErr: errors.New("the store was asked")}
			m, err := sessions.NewManager(sessions.Config{Codec: codec, Store: st, Clock: func() time.Time { return now }})
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			_, switchErr := m.Switch(t.Context(), "g", id)
			_, contextErr := m.AuthContext(t.Context(), "g", id)
			_, siblingErr := m.ResolveSibling(t.Context(), &sessions.Active{Payload: sessions.Payload{ChooserGroupID: "g"}}, id)
			for call, err := range map[string]error{
				"Switch": switchErr, "AuthContext": contextErr, "ResolveSibling": siblingErr, "Touch": m.Touch(t.Context(), id),
			} {
				if !errors.Is(err, sessions.ErrCurrentSessionExpired) {
					t.Errorf("%s: err = %v, want ErrCurrentSessionExpired", call, err)
				}
			}
			if !utf8.ValidString(id) {
				return // the cookie payload is JSON and cannot carry it
			}
			value, err := codec.Encode(sessions.Payload{ChooserGroupID: "g", CurrentSessionID: id, IssuedAt: now.Unix()})
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if _, _, err := m.ResolveGroup(t.Context(), value); err != nil {
				t.Errorf("ResolveGroup: %v, want the group without a current session", err)
			}
		})
	}
}
