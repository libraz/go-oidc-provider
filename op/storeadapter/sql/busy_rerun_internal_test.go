package oidcsql

import (
	databasesql "database/sql"
	"testing"

	_ "modernc.org/sqlite"
)

// TestSQLite_AWaitForTheWriteLockIsNotRepeated: a write that waited out
// busy_timeout is not run again, while one refused at once for an outdated
// snapshot is.
func TestSQLite_AWaitForTheWriteLockIsNotRepeated(t *testing.T) {
	t.Parallel()

	dsn := "file:" + t.TempDir() + "/busy.db?_pragma=busy_timeout(20)&_pragma=journal_mode(WAL)"
	open := func() *databasesql.DB {
		db, err := databasesql.Open("sqlite", dsn)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	db, other := open(), open()
	must := func(e execer, query string) {
		t.Helper()
		if _, err := e.ExecContext(t.Context(), query); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	const write = "INSERT INTO n VALUES (1)"
	must(db, "CREATE TABLE n (v INTEGER)")
	s, err := New(db, SQLite())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	stale, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	var rows int
	if err := stale.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM n").Scan(&rows); err != nil {
		t.Fatalf("read: %v", err)
	}
	must(other, write)
	_, outdated := stale.ExecContext(t.Context(), write)
	_ = stale.Rollback()

	holder, err := other.Conn(t.Context())
	if err != nil {
		t.Fatalf("Conn: %v", err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	must(holder, "BEGIN IMMEDIATE")
	statements := 0
	_, waited := execRerun(t.Context(), execerFunc(func() (databasesql.Result, error) {
		statements++
		return db.ExecContext(t.Context(), write)
	}), "op", write)
	if waited == nil || statements != 1 {
		t.Errorf("a write under a held lock ran %d times and returned %v, want one failure", statements, waited)
	}
	must(holder, "ROLLBACK")

	for name, tc := range map[string]struct {
		err  error
		runs int
	}{
		"the lock stayed taken": {waited, 1},
		"outdated snapshot":     {outdated, lockConflictAttempts},
	} {
		runs := 0
		err := s.inInternalTx(t.Context(), "op", func(*internalTx) error {
			runs++
			return wrapErr("op", tc.err)
		})
		if err == nil || runs != tc.runs {
			t.Errorf("%s: ran %d times and returned %v, want %d runs and the failure", name, runs, err, tc.runs)
		}
	}
}
