package oidcsql

import (
	databasesql "database/sql"
	"errors"
	"testing"

	"github.com/go-sql-driver/mysql"
	_ "modernc.org/sqlite"
)

// TestInInternalTx_RerunsAnAbortButNotALockWaitTimeout pins that a deadlock
// victim is run again and that a transaction which already waited out the
// server's lock timeout is not, whatever language the server speaks.
func TestInInternalTx_RerunsAnAbortButNotALockWaitTimeout(t *testing.T) {
	t.Parallel()
	db, err := databasesql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := New(db, SQLite())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for name, tc := range map[string]struct {
		err  error
		runs int
	}{
		"deadlock":                        {&mysql.MySQLError{Number: 1213, Message: "デッドロックを検出しました"}, lockConflictAttempts},
		"lock wait timeout":               {&mysql.MySQLError{Number: 1205, Message: "ロック待ちがタイムアウトしました"}, 1},
		"lock wait timeout, message only": {errors.New("Lock wait timeout exceeded; try restarting transaction"), 1},
	} {
		runs := 0
		got := s.inInternalTx(t.Context(), "op", func(*internalTx) error {
			runs++
			return wrapErr("op", tc.err)
		})
		if !errors.Is(got, tc.err) || runs != tc.runs {
			t.Errorf("%s: ran %d times and returned %v, want %d runs and the engine's error", name, runs, got, tc.runs)
		}
	}
}
