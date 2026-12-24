package oidcsql

import (
	"context"
	databasesql "database/sql"
	"errors"
	"testing"

	"github.com/go-sql-driver/mysql"
	_ "modernc.org/sqlite"
)

// victimExecer aborts the first statements as a MySQL deadlock would, and runs
// the rest on the database behind it.
type victimExecer struct {
	execer
	aborts, calls int
}

func (v *victimExecer) ExecContext(ctx context.Context, query string, args ...any) (databasesql.Result, error) {
	v.calls++
	if v.calls <= v.aborts {
		return nil, &mysql.MySQLError{Number: 1213, Message: "Deadlock found when trying to get lock"}
	}
	return v.execer.ExecContext(ctx, query, args...)
}

func TestExecRerun_RunsADeadlockVictimAgain(t *testing.T) {
	t.Parallel()

	db, err := databasesql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)

	for name, tc := range map[string]struct{ aborts, wantCalls int }{
		"no conflict":     {0, 1},
		"one conflict":    {1, 2},
		"always conflict": {100, lockConflictAttempts},
	} {
		pool := &victimExecer{execer: db, aborts: tc.aborts}
		_, err := execRerun(t.Context(), pool, "op", "SELECT 1")
		if pool.calls != tc.wantCalls || (err != nil) != (tc.aborts >= lockConflictAttempts) {
			t.Errorf("%s: %d statements, %v; want %d statements", name, pool.calls, err, tc.wantCalls)
		}
	}
	other := errors.New("disk full")
	calls := 0
	_, err = execRerun(t.Context(), execerFunc(func() (databasesql.Result, error) { calls++; return nil, other }), "op", "SELECT 1")
	if calls != 1 || !errors.Is(err, other) {
		t.Errorf("another failure: %d statements, %v; want one and the failure", calls, err)
	}
}

type execerFunc func() (databasesql.Result, error)

func (f execerFunc) ExecContext(context.Context, string, ...any) (databasesql.Result, error) {
	return f()
}
