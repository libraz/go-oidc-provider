package sessions_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/sessions"
)

// TestManager_AddAccount_AlreadyInGroup pins that a chooser group lists an
// account once: signing in again as a non-current member through the
// add-account link replaces that member's session.
func TestManager_AddAccount_AlreadyInGroup(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	mgr, advance := chooserManager(t, t0)
	ctx := context.Background()
	first := establishFresh(t, mgr, sessions.Login{Subject: "user-a", AuthTime: t0}, t0)
	second := establishAddAccount(t, mgr, first.Cookie, sessions.Login{Subject: "user-b", AuthTime: t0}, t0)
	active, err := mgr.Resolve(ctx, second.Cookie)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	advance(time.Minute)
	now := t0.Add(time.Minute)
	again := establishPlan(t, mgr, sessions.EstablishPlan{
		Active:                   active,
		Login:                    sessions.Login{Subject: "user-a", AuthTime: now, AMR: []string{"otp"}},
		FreshAuthn:               true,
		StableSessionID:          nextStableID("session"),
		StableChooserGroupID:     nextStableID("chooser"),
		ChooserAddAccount:        true,
		ChooserAddAccountGroupID: first.ChooserGroupID,
		Now:                      now,
	})

	accounts, err := mgr.Accounts(ctx, first.ChooserGroupID)
	if err != nil {
		t.Fatalf("Accounts: %v", err)
	}
	subjects := make([]string, 0, len(accounts))
	for _, a := range accounts {
		subjects = append(subjects, a.Subject)
	}
	slices.Sort(subjects)
	if !slices.Equal(subjects, []string{"user-a", "user-b"}) {
		t.Errorf("group accounts=%v want each account once", subjects)
	}
	current, err := mgr.Resolve(ctx, again.Cookie)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if s := current.Session; s.Subject != "user-a" || !s.AuthTime.Equal(now) || !slices.Equal(s.AMR, []string{"otp"}) {
		t.Errorf("current session=%+v want user-a with the new authentication", s)
	}
}
