//go:build testcontainers

package oidcsql_test

import (
	databasesql "database/sql"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestPostgres_RevocationReachesSuccessorOfARotationItWaitedOn pins that a
// set-wide revocation retires the successor of a rotation that was still
// uncommitted when it started. Under READ COMMITTED the revoking UPDATE
// waits on the predecessor's row and then never sees the successor.
func TestPostgres_RevocationReachesSuccessorOfARotationItWaitedOn(t *testing.T) {
	t.Parallel()
	newDB := newPostgresDBFactory(t)
	for name, revoke := range map[string]func(*testing.T, store.RefreshTokenStore) error{
		"by grant": func(t *testing.T, rt store.RefreshTokenStore) error {
			t.Helper()
			return rt.RevokeByGrant(t.Context(), "grant-raced")
		},
		"by client": func(t *testing.T, rt store.RefreshTokenStore) error {
			t.Helper()
			return rt.(store.RevokeByClient).RevokeByClient(t.Context(), "client-raced")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := newDB(t)
			s, err := oidcsql.New(db, oidcsql.Postgres(), oidcsql.WithClock(&fixedClock{now: contract.Reference}))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if err := s.Migrate(ctx); err != nil {
				t.Fatalf("Migrate: %v", err)
			}
			root, next := guardRefresh(contract.Reference, "raced-root", nil), guardRefresh(contract.Reference, "raced-next", strPtrSQL("raced-root"))
			root.GrantID, next.GrantID = "grant-raced", "grant-raced"
			root.ClientID, next.ClientID = "client-raced", "client-raced"
			if err := s.RefreshTokens().Save(ctx, root); err != nil {
				t.Fatalf("Save root: %v", err)
			}

			tx, err := s.BeginTx(ctx)
			if err != nil {
				t.Fatalf("BeginTx: %v", err)
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.RefreshTokens().Consume(ctx, root.ID); err != nil {
				t.Fatalf("Consume root: %v", err)
			}
			if err := tx.RefreshTokens().Save(ctx, next); err != nil {
				t.Fatalf("Save successor: %v", err)
			}

			revoked := make(chan error, 1)
			go func() { revoked <- revoke(t, s.RefreshTokens()) }()
			waitForLockWaiter(t, db)
			if err := tx.Commit(); err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if err := <-revoked; err != nil {
				t.Fatalf("revoke: %v", err)
			}
			got, err := s.RefreshTokens().Find(ctx, next.ID)
			if err != nil {
				t.Fatalf("Find successor: %v", err)
			}
			if !got.Revoked {
				t.Fatal("the successor committed while the revocation waited was left live")
			}
		})
	}
}

// waitForLockWaiter returns once a session of db's database is blocked on
// a row lock.
func waitForLockWaiter(t *testing.T, db *databasesql.DB) {
	t.Helper()
	for end := time.Now().Add(hungAfter); time.Now().Before(end); {
		var waiting int
		err := db.QueryRowContext(t.Context(),
			"SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").Scan(&waiting)
		if err != nil {
			t.Fatalf("read pg_stat_activity: %v", err)
		}
		if waiting > 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("the revocation never blocked on the rotation's row")
}
