package oidcsql_test

import (
	databasesql "database/sql"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// overlongName is one character longer than MySQL's client_name column.
var overlongName = strings.Repeat("n", 256)

func TestSQLite_KeepsAnOverlongValueWhole(t *testing.T) {
	t.Parallel()
	db := openSQLite(t)
	s := migratedStore(t, db, oidcsql.SQLite())
	assertKeepsOverlongName(t, s)

	// A declared length changes nothing: SQLite does not enforce it.
	if _, err := db.ExecContext(t.Context(), "CREATE TABLE bounded (v VARCHAR(255) NOT NULL)"); err != nil {
		t.Fatalf("create the bounded table: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), "INSERT INTO bounded (v) VALUES (?)", overlongName); err != nil {
		t.Fatalf("insert the over-long value: %v", err)
	}
	var got string
	if err := db.QueryRowContext(t.Context(), "SELECT v FROM bounded").Scan(&got); err != nil {
		t.Fatalf("read the over-long value: %v", err)
	}
	if got != overlongName {
		t.Errorf("stored %d characters, want %d", len(got), len(overlongName))
	}
}

func assertKeepsOverlongName(t *testing.T, s *oidcsql.Store) {
	t.Helper()
	assertKeepsName(t, s, overlongName)
}

func assertKeepsName(t *testing.T, s *oidcsql.Store, name string) {
	t.Helper()
	if err := s.RegisterClient(t.Context(), &store.Client{ID: "kept-name", ClientName: name}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	client, err := s.Clients().GetClient(t.Context(), "kept-name")
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if client.ClientName != name {
		t.Errorf("stored a name of %d bytes, want %d", len(client.ClientName), len(name))
	}
}

func migratedStore(t *testing.T, db *databasesql.DB, d oidcsql.Dialect) *oidcsql.Store {
	t.Helper()
	s, err := oidcsql.New(db, d)
	if err != nil {
		t.Fatalf("oidcsql.New: %v", err)
	}
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return s
}
