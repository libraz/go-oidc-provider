package oidcsql_test

import (
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestSQLite_TransactionWithoutGrantsTable: a configuration that keeps only its
// passkeys here creates no grants table, which a transaction names to take the
// write lock.
func TestSQLite_TransactionWithoutGrantsTable(t *testing.T) {
	t.Parallel()

	db := openSQLite(t)
	s := migratedStore(t, db, oidcsql.SQLite())
	exec(t, db, "DROP TABLE oidc_grants")
	rec := &store.PasskeyRecord{CredentialID: []byte("cred"), Subject: "sub", SignCount: 1, CreatedAt: time.Now().UTC()}
	if err := s.Passkeys().Put(t.Context(), rec); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := s.Passkeys().UpdateAssertion(t.Context(), rec.CredentialID, store.PasskeyAssertionUpdate{SignCount: 2, ExpectedSignCount: 1}); err != nil {
		t.Errorf("UpdateAssertion without the grants table: %v", err)
	}
}
