package oidcsql_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

func TestSQLite_OverlongIdentifiersAreUnknown(t *testing.T) {
	t.Parallel()
	runOverlongIdentifiers(t, newSQLiteFactory(t))
}

// runOverlongIdentifiers pins that a subject or username longer than the store
// can hold is one it knows nothing about: every lookup and delete behind
// revoking or erasing a subject answers so, without an error of the engine.
func runOverlongIdentifiers(t *testing.T, f contract.Factory) {
	t.Helper()
	s, ok := f(t).Store.(*oidcsql.Store)
	if !ok {
		t.Fatal("the factory did not produce an *oidcsql.Store")
	}
	ctx := t.Context()
	if err := s.Grants().Save(ctx, &store.Grant{ID: "kept", Subject: strings.Repeat("s", 255), ClientID: "client"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	sessions, ok := s.Sessions().(store.SessionSubjectDeleter)
	if !ok {
		t.Fatal("the session store does not implement store.SessionSubjectDeleter")
	}
	lockouts, ok := s.AuthnLockouts().(store.AuthnLockoutDeleter)
	if !ok {
		t.Fatal("the lockout store does not implement store.AuthnLockoutDeleter")
	}
	for _, length := range []int{256, 3000} {
		long := strings.Repeat("s", length)
		_, userErr := s.Users().FindBySubject(ctx, long)
		_, nameErr := s.UserPasswords().FindByUsername(ctx, long)
		for what, err := range map[string]error{
			"Users.FindBySubject":          userErr,
			"UserPasswords.FindByUsername": nameErr,
			"AuthnLockouts.Delete":         lockouts.Delete(ctx, long),
			"TOTPs.Delete":                 s.TOTPs().Delete(ctx, long),
			"RecoveryCodes.Delete":         s.RecoveryCodes().Delete(ctx, long),
			"EmailOTPs.Delete":             s.EmailOTPs().Delete(ctx, long),
		} {
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s with %d characters: %v", what, length, err)
			}
		}
		if !errors.Is(userErr, store.ErrNotFound) || !errors.Is(nameErr, store.ErrNotFound) {
			t.Errorf("%d characters: user lookups = %v, %v, want ErrNotFound", length, userErr, nameErr)
		}
		if err := sessions.DeleteBySubject(ctx, long); err != nil {
			t.Errorf("Sessions.DeleteBySubject with %d characters: %v", length, err)
		}
		if grants, err := s.Grants().ListBySubject(ctx, long); err != nil || len(grants) != 0 {
			t.Errorf("Grants.ListBySubject with %d characters = %d grants, %v", length, len(grants), err)
		}
		if keys, err := s.Passkeys().ListBySubject(ctx, long); err != nil || len(keys) != 0 {
			t.Errorf("Passkeys.ListBySubject with %d characters = %d records, %v", length, len(keys), err)
		}
	}
	if _, err := s.Grants().Find(ctx, "kept"); err != nil {
		t.Errorf("the grant of the 255-character subject: %v", err)
	}
}
