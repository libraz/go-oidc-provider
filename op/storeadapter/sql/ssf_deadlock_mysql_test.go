//go:build testcontainers

package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestMySQL_SSFQueueWritesSurviveADeadlock makes each write that settles or
// leases a queued event the victim of a deadlock, once, and expects it to
// succeed all the same.
func TestMySQL_SSFQueueWritesSurviveADeadlock(t *testing.T) {
	t.Parallel()
	onSupportedMySQL(t, testSSFQueueWritesSurviveADeadlock)
}

func testSSFQueueWritesSurviveADeadlock(t *testing.T, image string) { //nolint:thelper // a test body: a failure names its own line.
	openDB := newMySQLServerDBFactory(t, image, false)
	due := contract.Reference.Add(-time.Minute)
	for name, write := range map[string]func(ctx context.Context, events store.SSFEventStore) error{
		"Ack": func(ctx context.Context, events store.SSFEventStore) error {
			return events.Ack(ctx, "stream-a", []string{"wanted"})
		},
		"Reschedule": func(ctx context.Context, events store.SSFEventStore) error {
			return events.Reschedule(ctx, "wanted", contract.Reference.Add(time.Hour), 1)
		},
		"ClaimDue": func(ctx context.Context, events store.SSFEventStore) error {
			got, err := events.ClaimDue(ctx, contract.Reference, 1, 1, time.Minute)
			if err == nil && len(got) != 1 {
				err = fmt.Errorf("claimed %d events, want 1", len(got))
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := openDB(t)
			s, err := oidcsql.New(db, oidcsql.MySQL(), oidcsql.WithClock(&fixedClock{now: contract.Reference}))
			if err != nil {
				t.Fatalf("oidcsql.New: %v", err)
			}
			if err := s.Migrate(ctx); err != nil {
				t.Fatalf("Migrate: %v", err)
			}
			events := s.SSFEvents()
			if err := events.Enqueue(ctx, ssfClaimEvent("wanted", "stream-a", due)); err != nil {
				t.Fatalf("Enqueue: %v", err)
			}

			rival := beginHoldingIndexEntry(t, db)
			result := make(chan error, 1)
			go func() { result <- write(ctx, events) }()
			waitForLockWait(t, db)
			// The write holds the row and waits for the index entry. Asking for
			// the row closes the circle, and InnoDB ends the smaller side.
			if _, err := rival.ExecContext(ctx, "UPDATE oidc_ssf_events SET attempts = 9 WHERE jti = 'wanted'"); err != nil {
				t.Fatalf("the other transaction lost, so the write was not the victim: %v", err)
			}
			if err := rival.Rollback(); err != nil {
				t.Fatalf("Rollback: %v", err)
			}
			if err := <-result; err != nil {
				t.Errorf("%s = %v; want it run again after the deadlock", name, err)
			}
		})
	}
}

// beginHoldingIndexEntry starts a transaction that holds the due-index entry of
// the queued event but not its row, and has written more than one event's worth,
// so a deadlock ends the other side.
func beginHoldingIndexEntry(t *testing.T, db *databasesql.DB) *databasesql.Tx {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	for i := range 50 {
		if _, err := tx.ExecContext(t.Context(),
			"INSERT INTO oidc_consumed_jtis (jti, expires_at) VALUES (?, 1)", fmt.Sprintf("ballast-%d", i)); err != nil {
			t.Fatalf("INSERT: %v", err)
		}
	}
	// A shared lock over a covering index leaves the row itself alone.
	var jti string
	if err := tx.QueryRowContext(t.Context(),
		"SELECT jti FROM oidc_ssf_events FORCE INDEX (idx_oidc_ssf_events_due)"+
			" WHERE delivery_method = 'push' AND held = 0 AND stream_id = 'stream-a' FOR SHARE").Scan(&jti); err != nil {
		t.Fatalf("SELECT FOR SHARE: %v", err)
	}
	return tx
}

// waitForLockWait returns once a statement on db's schema waits for a row lock.
func waitForLockWait(t *testing.T, db *databasesql.DB) {
	t.Helper()
	ticks := time.NewTicker(20 * time.Millisecond)
	defer ticks.Stop()
	deadline := time.After(20 * time.Second)
	for {
		var waiting int
		if err := db.QueryRowContext(t.Context(),
			"SELECT COUNT(*) FROM performance_schema.data_locks"+
				" WHERE OBJECT_SCHEMA = DATABASE() AND LOCK_STATUS = 'WAITING'").Scan(&waiting); err != nil {
			t.Fatalf("data_locks: %v", err)
		}
		if waiting > 0 {
			return
		}
		select {
		case <-ticks.C:
		case <-deadline:
			t.Fatal("the write never waited for the held index entry")
		}
	}
}
