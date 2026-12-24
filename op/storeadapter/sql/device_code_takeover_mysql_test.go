//go:build testcontainers

package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestMySQL_ReclaimOfAUserCodeLocksThePrimaryKeyFirst: a save that takes over
// an expired user_code meets another connection that holds the expired row by
// its primary key and goes on to delete it, as the sweep and a rival save do.
// A reclaim that locked the user_code index first would hold what the other one
// needs next, a deadlock on every run. The re-run hides it from the caller, so
// the test reads the server's own count.
func TestMySQL_ReclaimOfAUserCodeLocksThePrimaryKeyFirst(t *testing.T) {
	t.Parallel()
	onSupportedMySQL(t, func(t *testing.T, image string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		db := newMySQLServerDBFactory(t, image, false)(t) // a server of its own: the count is global
		clock := &fixedClock{now: contract.Reference}
		s, err := oidcsql.New(db, oidcsql.MySQL(), oidcsql.WithClock(clock))
		if err != nil {
			t.Fatalf("oidcsql.New: %v", err)
		}
		if err := s.Migrate(ctx); err != nil {
			t.Fatalf("Migrate: %v", err)
		}
		const userCode = "BCDFGHJK"
		save := func(id string) error {
			return s.DeviceCodes().Save(ctx, &store.DeviceCode{
				ID: id, UserCode: userCode, ClientID: "client", Status: store.DeviceCodeStatusPending,
				IssuedAt: clock.now, ExpiresAt: clock.now.Add(time.Minute),
			})
		}
		if err := save("expired"); err != nil {
			t.Fatalf("Save: %v", err)
		}
		clock.now = clock.now.Add(time.Hour)

		count := func(query string) (n int) {
			t.Helper()
			if err := db.QueryRowContext(ctx, query).Scan(&n); err != nil {
				t.Fatalf("%s: %v", query, err)
			}
			return n
		}
		const deadlocks = "SELECT `COUNT` FROM information_schema.INNODB_METRICS WHERE NAME = 'lock_deadlocks' AND STATUS = 'enabled'"
		before := count(deadlocks)

		var rowID string
		if err := db.QueryRowContext(ctx, "SELECT id FROM oidc_device_codes").Scan(&rowID); err != nil {
			t.Fatalf("read the row: %v", err)
		}
		rival, err := db.BeginTx(ctx, &databasesql.TxOptions{})
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		defer func() { _ = rival.Rollback() }()
		if err := rival.QueryRowContext(ctx, "SELECT id FROM oidc_device_codes WHERE id = ? FOR UPDATE", rowID).Scan(&rowID); err != nil {
			t.Fatalf("lock the row: %v", err)
		}
		saved := make(chan error, 1)
		go func() { saved <- save("next") }()
		for count("SELECT COUNT(*) FROM performance_schema.data_lock_waits") == 0 {
			select {
			case err := <-saved:
				t.Fatalf("Save = %v without waiting for the locked row", err)
			case <-time.After(10 * time.Millisecond):
			}
		}
		if _, err := rival.ExecContext(ctx, "DELETE FROM oidc_device_codes WHERE id = ?", rowID); err != nil {
			t.Errorf("delete by the holder of the row: %v", err)
		}
		if err := rival.Commit(); err != nil {
			t.Errorf("Commit: %v", err)
		}
		if err := <-saved; err != nil {
			t.Errorf("Save over the expired user_code: %v", err)
		}
		if n := count(deadlocks) - before; n != 0 {
			t.Errorf("the server resolved %d deadlocks, want none", n)
		}
	})
}
