package contract

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// --- UserStore -------------------------------------------------------------

// UserStore is read-only from the library's perspective — embedders own
// the write path through their own admin plane — so everything past the
// absent-subject case needs a directory entry the harness cannot create
// on its own. [Backend.SeedUser] is that hook; the sub-tests that need
// it skip when a backend does not supply one. The user store is not part
// of [store.Store]; a backend passes it as [Backend.Users] and every case
// here skips when it is nil.

//nolint:gochecknoglobals // sub-test table; declared once so [Run] can iterate.
var userStoreCases = []subtest{
	{"FindMissing", userStoreFindMissing},
	{"FindBySubjectRoundTrip", userStoreFindBySubject},
	{"SubjectMatchesVerbatim", userSubjectVerbatim},
	{"FindByUsernameResolvesSameSubject", userPasswordFindByUsername},
	{"FindByUsernameMissing", userPasswordFindByUsernameMissing},
	{"ReadPasswordHashRoundTrip", userPasswordReadHash},
	{"ReadPasswordHashMissingSubject", userPasswordReadHashMissing},
	{"UpdatePasswordHashRoundTrip", userPasswordUpdateHash},
	{"UpdatePasswordHashMissingSubject", userPasswordUpdateHashMissing},
	{"UpdatePasswordHashUnchanged", userPasswordUpdateHashUnchanged},
}

// usersBackend builds the backend and skips when it supplies no user
// store.
func usersBackend(t *testing.T, f Factory) Backend {
	t.Helper()
	b := f(t)
	if b.Users == nil {
		t.Skip("backend supplies no Users store")
	}
	return b
}

func userStoreFindMissing(t *testing.T, f Factory) {
	b := usersBackend(t, f)
	_, err := b.Users.FindBySubject(context.Background(), "contract-absent-subject")
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindBySubject missing: want ErrNotFound, got %v", err)
	}
}

// seededUserBackend arranges one directory entry and returns the
// backend alongside it, skipping when the backend cannot seed.
func seededUserBackend(t *testing.T, f Factory) (Backend, *store.User, string, []byte) {
	t.Helper()
	b := usersBackend(t, f)
	if b.SeedUser == nil {
		t.Skip("backend supplies no SeedUser hook")
	}
	user := &store.User{
		Subject:   "contract-user",
		Claims:    map[string]any{"name": "Contract User", "email": "user@example.com"},
		UpdatedAt: Reference,
	}
	const username = "contract-user@example.com"
	hash := []byte("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$Y29udHJhY3RoYXNo")
	b.SeedUser(t, user, username, hash)
	return b, user, username, hash
}

func userStoreFindBySubject(t *testing.T, f Factory) {
	b, want, _, _ := seededUserBackend(t, f)
	got, err := b.Users.FindBySubject(context.Background(), want.Subject)
	if err != nil {
		t.Fatalf("FindBySubject: %v", err)
	}
	if got.Subject != want.Subject {
		t.Fatalf("Subject = %q, want %q", got.Subject, want.Subject)
	}
	if got.Claims["name"] != want.Claims["name"] {
		t.Fatalf("Claims[name] = %v, want %v", got.Claims["name"], want.Claims["name"])
	}
	if !got.UpdatedAt.Equal(want.UpdatedAt) {
		t.Fatalf("UpdatedAt = %v, want %v", got.UpdatedAt, want.UpdatedAt)
	}
}

func requireUserPasswords(t *testing.T, users store.UserStore) store.UserPasswordStore {
	t.Helper()
	return requireCapability[store.UserPasswordStore](t, users)
}

// userPasswordFindByUsername pins that every lookup lands on one subject. The
// username as it was stored finds the user. Whether another spelling does is
// the directory's convention, but one that does names the same subject, and
// that subject leads to the user and the password hash.
func userPasswordFindByUsername(t *testing.T, f Factory) {
	b, want, username, hash := seededUserBackend(t, f)
	passwords := requireUserPasswords(t, b.Users)
	ctx := context.Background()

	for _, typed := range append([]string{username}, otherSpellings(username)...) {
		got, err := recordOf(passwords.FindByUsername(ctx, typed))
		if typed != username && errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			t.Errorf("FindByUsername(%q): %v", typed, err)
			continue
		}
		if got.Subject != want.Subject {
			t.Errorf("FindByUsername(%q) subject = %q, want %q", typed, got.Subject, want.Subject)
			continue
		}
		if u, err := recordOf(passwords.FindBySubject(ctx, got.Subject)); err != nil || u.Subject != want.Subject {
			t.Errorf("FindBySubject of the user %q finds = %v, %v", typed, u, err)
		}
		if h, err := passwords.ReadPasswordHash(ctx, got.Subject); err != nil || !bytes.Equal(h, hash) {
			t.Errorf("ReadPasswordHash of the user %q finds = %q, %v, want %q", typed, h, err, hash)
		}
	}
}

func userPasswordFindByUsernameMissing(t *testing.T, f Factory) {
	b, _, _, _ := seededUserBackend(t, f)
	passwords := requireUserPasswords(t, b.Users)

	// An unknown username must not resolve to a placeholder: the
	// orchestrator distinguishes "unknown user" from "wrong password"
	// internally and renders one invalid-credentials prompt either way.
	_, err := passwords.FindByUsername(context.Background(), "contract-absent@example.com")
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindByUsername(absent): want ErrNotFound, got %v", err)
	}
}

func userPasswordReadHash(t *testing.T, f Factory) {
	b, user, _, want := seededUserBackend(t, f)
	passwords := requireUserPasswords(t, b.Users)

	got, err := passwords.ReadPasswordHash(context.Background(), user.Subject)
	if err != nil {
		t.Fatalf("ReadPasswordHash: %v", err)
	}
	// The encoded hash round-trips verbatim: the library reads it as a
	// PHC string and any re-encoding would break verification.
	if !bytes.Equal(got, want) {
		t.Fatalf("ReadPasswordHash = %q, want %q", got, want)
	}
}

func userPasswordReadHashMissing(t *testing.T, f Factory) {
	b, _, _, _ := seededUserBackend(t, f)
	passwords := requireUserPasswords(t, b.Users)

	_, err := passwords.ReadPasswordHash(context.Background(), "contract-absent-subject")
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ReadPasswordHash(absent): want ErrNotFound, got %v", err)
	}
}

// requirePasswordHashUpdater skips the current test when the user store
// does not implement [store.UserPasswordHashUpdater].
func requirePasswordHashUpdater(t *testing.T, users store.UserStore) store.UserPasswordHashUpdater {
	t.Helper()
	return requireCapability[store.UserPasswordHashUpdater](t, users)
}

// rehashedPassword is the replacement hash the updater cases write.
const rehashedPassword = "$argon2id$v=19$m=65536,t=3,p=4$bmV3c2FsdA$cmVoYXNoZWQ" //nolint:gosec // fixture hash, not a credential.

// userPasswordUpdateHash pins that a rehash replaces the stored hash: the
// next ReadPasswordHash returns the new encoding verbatim, so the next
// login verifies against argon2id rather than the legacy scheme.
func userPasswordUpdateHash(t *testing.T, f Factory) {
	b, user, _, _ := seededUserBackend(t, f)
	updater := requirePasswordHashUpdater(t, b.Users)
	passwords := requireUserPasswords(t, b.Users)
	ctx := context.Background()

	if err := updater.UpdatePasswordHash(ctx, user.Subject, []byte(rehashedPassword)); err != nil {
		t.Fatalf("UpdatePasswordHash: %v", err)
	}
	got, err := passwords.ReadPasswordHash(ctx, user.Subject)
	if err != nil {
		t.Fatalf("ReadPasswordHash after update: %v", err)
	}
	if string(got) != rehashedPassword {
		t.Fatalf("ReadPasswordHash after update = %q, want %q", got, rehashedPassword)
	}
}

// userPasswordUpdateHashMissing pins the [store.ErrNotFound] answer for
// an unknown subject, which must not create a credential.
func userPasswordUpdateHashMissing(t *testing.T, f Factory) {
	b, _, _, _ := seededUserBackend(t, f)
	updater := requirePasswordHashUpdater(t, b.Users)
	passwords := requireUserPasswords(t, b.Users)
	ctx := context.Background()

	err := updater.UpdatePasswordHash(ctx, "contract-absent-subject", []byte(rehashedPassword))
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("UpdatePasswordHash(absent): want ErrNotFound, got %v", err)
	}
	if _, err := passwords.ReadPasswordHash(ctx, "contract-absent-subject"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ReadPasswordHash after a refused update: want ErrNotFound, got %v", err)
	}
}

// userPasswordUpdateHashUnchanged pins that only absence is reported as
// [store.ErrNotFound]: rewriting the hash a subject already carries is a
// successful update, even on an engine that counts changed rather than
// matched rows.
func userPasswordUpdateHashUnchanged(t *testing.T, f Factory) {
	b, user, _, hash := seededUserBackend(t, f)
	updater := requirePasswordHashUpdater(t, b.Users)

	if err := updater.UpdatePasswordHash(context.Background(), user.Subject, hash); err != nil {
		t.Fatalf("UpdatePasswordHash with the stored hash: %v", err)
	}
}
