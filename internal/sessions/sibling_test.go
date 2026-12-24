package sessions_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/sessions"
)

// TestManager_ResolveSibling loads another account of the browser's chooser
// group, and refuses a session outside that group or past its lifetime.
func TestManager_ResolveSibling(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	mgr, advance := chooserManager(t, t0)
	ctx := context.Background()
	first := establishFresh(t, mgr, sessions.Login{Subject: "user-a", AuthTime: t0}, t0)
	second := establishAddAccount(t, mgr, first.Cookie, sessions.Login{Subject: "user-b", AuthTime: t0}, t0)
	stranger := establishFresh(t, mgr, sessions.Login{Subject: "user-c", AuthTime: t0}, t0)
	active, err := mgr.Resolve(ctx, first.Cookie)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	before, err := mgr.Resolve(ctx, second.Cookie)
	if err != nil {
		t.Fatalf("Resolve sibling: %v", err)
	}
	strangerBefore, err := mgr.Resolve(ctx, stranger.Cookie)
	if err != nil {
		t.Fatalf("Resolve stranger: %v", err)
	}

	advance(time.Hour)
	sibling, err := mgr.ResolveSibling(ctx, active, second.SessionID)
	if err != nil {
		t.Fatalf("ResolveSibling: %v", err)
	}
	if sibling.Session.Subject != "user-b" || sibling.Payload.CurrentSessionID != second.SessionID {
		t.Errorf("sibling=%+v want user-b's session", sibling)
	}
	if !sibling.Session.ExpiresAt.After(before.Session.ExpiresAt) {
		t.Error("using the sibling did not extend its idle lifetime")
	}
	if _, err := mgr.ResolveSibling(ctx, active, stranger.SessionID); !errors.Is(err, sessions.ErrCookieInvalid) {
		t.Errorf("a session of another group: err=%v want ErrCookieInvalid", err)
	}
	untouched, err := mgr.Resolve(ctx, stranger.Cookie)
	if err != nil {
		t.Fatalf("Resolve stranger: %v", err)
	}
	if !untouched.Session.ExpiresAt.Equal(strangerBefore.Session.ExpiresAt) {
		t.Error("naming a session of another group extended its idle lifetime")
	}
	advance(400 * 24 * time.Hour)
	if _, err := mgr.ResolveSibling(ctx, active, second.SessionID); !errors.Is(err, sessions.ErrCurrentSessionExpired) {
		t.Errorf("an expired session: err=%v want ErrCurrentSessionExpired", err)
	}
}
