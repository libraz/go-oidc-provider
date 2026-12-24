package oidcsql_test

import (
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

func TestSQLite_UsernameMatchesItsOwnSpellingOnly(t *testing.T) {
	t.Parallel()
	runUsernameSpelling(t, newSQLiteFactory(t))
}

// runUsernameSpelling pins that usernames differing only in case or in a
// trailing space belong to different accounts, and that a spelling nobody
// registered finds none of them.
func runUsernameSpelling(t *testing.T, f contract.Factory) {
	t.Helper()
	b := f(t)
	s, ok := b.Store.(*oidcsql.Store)
	if !ok {
		t.Fatalf("factory produced %T, want *oidcsql.Store", b.Store)
	}
	ctx := t.Context()
	accounts := map[string]string{
		"lower":   "user@example.com",
		"capital": "User@example.com",
		"padded":  "user@example.com ",
	}
	for subject, username := range accounts {
		u := &store.User{Subject: subject, UpdatedAt: b.Now()}
		if err := s.PutUserWithPassword(ctx, u, username, []byte(subject+"-hash")); err != nil {
			t.Fatalf("PutUserWithPassword(%s, %q): %v", subject, username, err)
		}
	}
	for subject, username := range accounts {
		u, err := s.UserPasswords().FindByUsername(ctx, username)
		if err != nil {
			t.Errorf("FindByUsername(%q): %v, want %s", username, err, subject)
			continue
		}
		if u.Subject != subject {
			t.Errorf("FindByUsername(%q) = %s, want %s", username, u.Subject, subject)
		}
	}
	for _, username := range []string{"USER@example.com", "User@example.com ", " user@example.com"} {
		if u, err := s.UserPasswords().FindByUsername(ctx, username); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("FindByUsername(%q) = %v, %v; want ErrNotFound", username, u, err)
		}
	}
}
