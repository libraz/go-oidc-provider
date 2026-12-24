//nolint:testpackage // the test stops Migrate between two files.
package oidcsql

import (
	databasesql "database/sql"
	"fmt"
	"strings"
	"testing"
)

// TestSQLite_MigrateAgainAfterABusyFile stops Migrate at each file by a rival
// that holds the write lock, and expects a second call to finish the job.
func TestSQLite_MigrateAgainAfterABusyFile(t *testing.T) {
	t.Parallel()

	for _, journal := range []string{"DELETE", "WAL"} {
		for done := range int64(len(schemaReleases) + 1) {
			t.Run(fmt.Sprintf("%s, %d files applied", journal, done), func(t *testing.T) {
				t.Parallel()

				dsn := "file:" + t.TempDir() + "/oidc.db?_pragma=journal_mode(" + journal + ")"
				s, db := busyTestStore(t, dsn)
				rival, err := databasesql.Open("sqlite", dsn+"&_txlock=immediate")
				if err != nil {
					t.Fatalf("open the rival: %v", err)
				}
				t.Cleanup(func() { _ = rival.Close() })
				if done > 0 {
					migrateThrough(t, s, done)
				}
				before := sqliteSchemaShape(t, db)

				lock, err := rival.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatalf("lock the file: %v", err)
				}
				err = s.Migrate(t.Context())
				if want := migrationStem(done + 1); err == nil || !strings.Contains(err.Error(), "SQLITE_BUSY") || !strings.Contains(err.Error(), want) {
					t.Errorf("Migrate while the file is locked = %v, want SQLITE_BUSY at %s", err, want)
				}
				assertShape(t, "a refused Migrate changed the schema", sqliteSchemaShape(t, db), before)

				if err := lock.Rollback(); err != nil {
					t.Fatalf("release the file: %v", err)
				}
				assertMigrates(t, s, db)
			})
		}
	}
}

func busyTestStore(t *testing.T, dsn string) (*Store, *databasesql.DB) {
	t.Helper()
	db, err := databasesql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := New(db, SQLite())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s, db
}

// migrateThrough applies the first n files as Migrate does.
func migrateThrough(t *testing.T, s *Store, n int64) {
	t.Helper()
	sess, err := s.openMigrationSession(t.Context())
	if err != nil {
		t.Fatalf("open the migration session: %v", err)
	}
	defer sess.release()
	m := &migrator{s: s, conn: sess.conn, begin: sess.begin, r: connRunner{conn: sess.conn}, table: s.versionTable()}
	if err := m.applyFiles(t.Context(), 1, n); err != nil {
		t.Fatalf("apply the first %d files: %v", n, err)
	}
}

// assertMigrates expects Migrate to end where one call on an empty file does.
func assertMigrates(t *testing.T, s *Store, db *databasesql.DB) {
	t.Helper()
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate again: %v", err)
	}
	assertVersionRows(t, db, "oidc_schema_migrations", fmt.Sprintf("(%d, false)", len(schemaReleases)+1))
	assertShape(t, "Migrate after a stopped call does not reach the chain's schema",
		excludeTable(sqliteSchemaShape(t, db), "oidc_schema_migrations"), chainShape(t, s))
}
