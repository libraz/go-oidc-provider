package oidcsql

import (
	databasesql "database/sql"
	"errors"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestRecoveryPut_ReplacesABatchStoredMeanwhile: a batch another call committed
// between the DELETE and the INSERT is replaced like one that was there before.
func TestRecoveryPut_ReplacesABatchStoredMeanwhile(t *testing.T) {
	t.Parallel()

	taken := &mysql.MySQLError{Number: 1062, Message: "Duplicate entry 's-0' for key 'PRIMARY'"}
	for _, tc := range []struct {
		name        string
		only, execs int // which write is refused, and how many are made
		want        error
	}{
		{"one batch in between", 2, 5, nil},
		{"every insert refused", 0, lockConflictAttempts, taken},
	} {
		conn := &deadlockedConn{only: tc.only, err: taken}
		db := databasesql.OpenDB(conn)
		t.Cleanup(func() { _ = db.Close() })
		s, err := New(db, MySQL())
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = s.RecoveryCodes().Put(t.Context(), &store.RecoveryBatch{
			Subject: "s", Codes: []store.RecoveryCode{{Hash: "a"}, {Hash: "b"}},
		})
		if !errors.Is(err, tc.want) || conn.execs != tc.execs {
			t.Errorf("%s: %d writes and %v, want %d and %v", tc.name, conn.execs, err, tc.execs, tc.want)
		}
	}
}
