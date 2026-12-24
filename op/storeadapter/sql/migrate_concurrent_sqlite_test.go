package oidcsql_test

import (
	databasesql "database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestSQLite_ConcurrentMigrateOfAnEmptyDatabase pins that processes
// starting together on one empty file all succeed: the tables of a rival's
// first migration must not read as a database without a version.
func TestSQLite_ConcurrentMigrateOfAnEmptyDatabase(t *testing.T) {
	t.Parallel()
	for round := range 10 {
		// The three rivals hold the write lock in turn, 46 seconds together
		// under the race detector on a busy host.
		dsn := "file:" + filepath.Join(t.TempDir(), fmt.Sprintf("m%d.db", round)) +
			"?_pragma=busy_timeout(600000)&_pragma=journal_mode(WAL)&_txlock=immediate"
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i := range errs {
			db, err := databasesql.Open("sqlite", dsn)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			t.Cleanup(func() { _ = db.Close() })
			s, err := oidcsql.New(db, oidcsql.SQLite())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			wg.Go(func() { errs[i] = s.Migrate(t.Context()) })
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d, Migrate %d: %v", round, i, err)
			}
		}
	}
}

// TestSQLite_MigrateWaitsForAFileInUse pins that Migrate waits for a new
// file another process is writing, which refuses the switch to WAL that
// opening the connection asks for.
func TestSQLite_MigrateWaitsForAFileInUse(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "busy.db")
	rival, err := databasesql.Open("sqlite", "file:"+path+"?_txlock=immediate")
	if err != nil {
		t.Fatalf("open the rival: %v", err)
	}
	t.Cleanup(func() { _ = rival.Close() })
	tx, err := rival.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("lock the file: %v", err)
	}
	db, err := databasesql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(1)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(t.Context()); err == nil {
		t.Fatal("the file in use accepted the switch to WAL; the case proves nothing")
	}
	s, err := oidcsql.New(db, oidcsql.SQLite())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	time.AfterFunc(200*time.Millisecond, func() { _ = tx.Rollback() })
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
}
