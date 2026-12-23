package oidcsql_test

import (
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

func TestSQLite_PutUserWithPasswordKeepsUsernameOwner(t *testing.T) {
	t.Parallel()
	runTakenUsername(t, newSQLiteFactory(t))
}

// runTakenUsername pins that seeding an account under a username another
// subject holds is refused, whether or not the seeded subject exists, and
// changes neither account.
func runTakenUsername(t *testing.T, f contract.Factory) {
	t.Helper()
	b := f(t)
	s, ok := b.Store.(*oidcsql.Store)
	if !ok {
		t.Fatalf("factory produced %T, want *oidcsql.Store", b.Store)
	}
	ctx := t.Context()
	put := func(subject, username, hash string) error {
		return s.PutUserWithPassword(ctx, &store.User{Subject: subject, UpdatedAt: b.Now()}, username, []byte(hash))
	}
	for subject, username := range map[string]string{"owner": "taken", "other": "free"} {
		if err := put(subject, username, subject+"-hash"); err != nil {
			t.Fatalf("seed %s: %v", subject, err)
		}
	}
	for _, subject := range []string{"newcomer", "other"} {
		if err := put(subject, "taken", "stolen"); !errors.Is(err, store.ErrAlreadyExists) {
			t.Errorf("PutUserWithPassword(%s, taken) = %v, want ErrAlreadyExists", subject, err)
		}
	}
	for username, subject := range map[string]string{"taken": "owner", "free": "other"} {
		u, err := s.UserPasswords().FindByUsername(ctx, username)
		if err != nil || u.Subject != subject {
			t.Fatalf("FindByUsername(%s) = %v, %v; want %s", username, u, err, subject)
		}
		hash, err := s.UserPasswords().ReadPasswordHash(ctx, subject)
		if err != nil || string(hash) != subject+"-hash" {
			t.Errorf("hash of %s = %q, %v; want it unchanged", subject, hash, err)
		}
	}
	if _, err := s.Users().FindBySubject(ctx, "newcomer"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the refused account exists: %v", err)
	}
	// Seeding what is already stored changes no row and still succeeds.
	if err := put("owner", "taken", "owner-hash"); err != nil {
		t.Errorf("repeat of a stored account: %v", err)
	}
}
