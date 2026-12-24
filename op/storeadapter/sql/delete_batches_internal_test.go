package oidcsql

import (
	"context"
	databasesql "database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/go-sql-driver/mysql"
)

// TestDeleteInBatches_ReturnsWhatItDeletedWithTheError fails the third batch.
// The caller has to hear of the two before it: they are committed, and a sweep
// that deleted something is worth going on with.
func TestDeleteInBatches_ReturnsWhatItDeletedWithTheError(t *testing.T) {
	t.Parallel()

	full := errors.New("disk full")
	calls := 0
	n, err := deleteInBatches(t.Context(), execerFunc(func() (databasesql.Result, error) {
		if calls++; calls == 3 {
			return nil, full
		}
		return driver.RowsAffected(sweepBatch), nil
	}), "op", "DELETE")
	if n != 2*sweepBatch || !errors.Is(err, full) {
		t.Errorf("deleted %d, %v; want the %d of the first two batches and the failure", n, err, 2*sweepBatch)
	}
}

// deadlockedConn is a connection whose writes MySQL gives up as a deadlock
// victim: every one, or the one numbered only if that is set. It counts them.
type deadlockedConn struct {
	driver.Conn
	execs, only int
	err         error // what a write fails with instead, if set
}

func (c *deadlockedConn) Connect(context.Context) (driver.Conn, error) { return c, nil }
func (c *deadlockedConn) Driver() driver.Driver                        { return nil }
func (c *deadlockedConn) Begin() (driver.Tx, error)                    { return c, nil }
func (c *deadlockedConn) Commit() error                                { return nil }
func (c *deadlockedConn) Rollback() error                              { return nil }
func (c *deadlockedConn) Close() error                                 { return nil }

func (c *deadlockedConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	c.execs++
	if c.only != 0 && c.execs != c.only {
		return driver.RowsAffected(1), nil
	}
	if c.err != nil {
		return nil, c.err
	}
	return nil, &mysql.MySQLError{Number: 1213, Message: "Deadlock found when trying to get lock"}
}

// TestExecRerun_LeavesADeadlockInATransactionToItsCaller: the engine has rolled
// back the whole transaction, so a second statement would run without the first.
func TestExecRerun_LeavesADeadlockInATransactionToItsCaller(t *testing.T) {
	t.Parallel()

	conn := &deadlockedConn{}
	db := databasesql.OpenDB(conn)
	t.Cleanup(func() { _ = db.Close() })
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := execRerun(t.Context(), txRunner{tx: tx}, "op", "DELETE"); !isRerunnable(err) {
		t.Errorf("error = %v, want the deadlock", err)
	}
	if conn.execs != 1 {
		t.Errorf("%d statements, want 1", conn.execs)
	}
}
