package inmem_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

func TestUpdatePasswordHash_ReplacesHash(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := inmem.New()
	st.PutUserWithPassword(ctx, &store.User{Subject: "sub-1"}, "alice", []byte("old"))

	up, ok := st.UserPasswords().(store.UserPasswordHashUpdater)
	if !ok {
		t.Fatal("inmem user store does not implement UserPasswordHashUpdater")
	}
	enc := []byte("$argon2id$new")
	if err := up.UpdatePasswordHash(ctx, "sub-1", enc); err != nil {
		t.Fatalf("UpdatePasswordHash: %v", err)
	}
	enc[0] = 'X' // the store must have copied the input
	got, err := st.UserPasswords().ReadPasswordHash(ctx, "sub-1")
	if err != nil {
		t.Fatalf("ReadPasswordHash: %v", err)
	}
	if string(got) != "$argon2id$new" {
		t.Fatalf("hash = %q, want $argon2id$new", got)
	}
}

func TestUpdatePasswordHash_SetsHashForPasswordlessUser(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := inmem.New()
	st.PutUser(ctx, &store.User{Subject: "sub-1"})

	up := st.UserPasswords().(store.UserPasswordHashUpdater)
	if err := up.UpdatePasswordHash(ctx, "sub-1", []byte("h")); err != nil {
		t.Fatalf("UpdatePasswordHash: %v", err)
	}
	if _, err := st.UserPasswords().ReadPasswordHash(ctx, "sub-1"); err != nil {
		t.Fatalf("ReadPasswordHash: %v", err)
	}
}

func TestUpdatePasswordHash_UnknownSubject(t *testing.T) {
	t.Parallel()
	up := inmem.New().UserPasswords().(store.UserPasswordHashUpdater)
	err := up.UpdatePasswordHash(context.Background(), "nobody", []byte("h"))
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("err = %v, want store.ErrNotFound", err)
	}
}

func TestPutUserWithPassword_ReplacesTheOldCredential(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := inmem.New()
	st.PutUserWithPassword(ctx, &store.User{Subject: "sub-1"}, "alice", []byte("h"))
	st.PutUserWithPassword(ctx, &store.User{Subject: "sub-1"}, "alice2", nil)

	if _, err := st.UserPasswords().FindByUsername(ctx, "alice"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("FindByUsername of the replaced username = %v, want store.ErrNotFound", err)
	}
	if got, err := st.UserPasswords().FindByUsername(ctx, "alice2"); err != nil || got.Subject != "sub-1" {
		t.Errorf("FindByUsername of the new username = %v, %v", got, err)
	}
	if _, err := st.UserPasswords().ReadPasswordHash(ctx, "sub-1"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("ReadPasswordHash after clearing it = %v, want store.ErrNotFound", err)
	}
}

// TestFindByUsername_ComparesBytes pins this directory's convention: usernames
// that differ in letter case or in a trailing space name different users.
func TestFindByUsername_ComparesBytes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := inmem.New()
	users := []struct{ username, sub string }{
		{"user@example.com", "sub-lower"},
		{"User@example.com", "sub-upper"},
		{"user@example.com ", "sub-spaced"},
	}
	for _, u := range users {
		st.PutUserWithPassword(ctx, &store.User{Subject: u.sub}, u.username, []byte("h"))
	}
	for _, u := range users {
		if got, err := st.UserPasswords().FindByUsername(ctx, u.username); err != nil || got.Subject != u.sub {
			t.Errorf("FindByUsername(%q) = %v, %v, want %s", u.username, got, err, u.sub)
		}
	}
	if _, err := st.UserPasswords().FindByUsername(ctx, "USER@EXAMPLE.COM"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("FindByUsername of a spelling never stored = %v, want store.ErrNotFound", err)
	}
}
