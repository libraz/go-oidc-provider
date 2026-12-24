//go:build testcontainers

package oidcsql_test

import (
	databasesql "database/sql"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

func TestPostgres_GrantsOfDifferentUsersAtOnce(t *testing.T) {
	t.Parallel()
	runGrantsOfDifferentUsers(t, migratedStore(t, newPostgresDBFactory(t)(t), oidcsql.Postgres()))
}

func TestMySQL_GrantsOfDifferentUsersAtOnce(t *testing.T) {
	t.Parallel()
	runGrantsOfDifferentUsers(t, migratedStore(t, newMySQLDBFactory(t, false)(t), oidcsql.MySQL()))
}

// TestPostgres_FirstGrantsUnderAStricterDefault: the login that waited for the
// first grant of its pair is given that grant, whatever isolation level the
// server applies to a transaction that names none.
func TestPostgres_FirstGrantsUnderAStricterDefault(t *testing.T) {
	t.Parallel()

	for _, level := range []string{"repeatable read", "serializable"} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := newPostgresDBFactory(t, func(dsn string) string {
				return dsn + "&default_transaction_isolation=" + url.PathEscape(level)
			})(t)
			s := migratedStore(t, db, oidcsql.Postgres())

			first, err := s.BeginTx(ctx)
			if err != nil {
				t.Fatalf("BeginTx: %v", err)
			}
			defer func() { _ = first.Rollback() }()
			if _, err := first.Grants().FindBySubjectClient(ctx, "s", "c"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("FindBySubjectClient on an empty store = %v, want ErrNotFound", err)
			}

			found := make(chan error, 1)
			go func() {
				second, err := s.BeginTx(ctx)
				if err == nil {
					_, err = second.Grants().FindBySubjectClient(ctx, "s", "c")
					_ = second.Rollback()
				}
				found <- err
			}()
			awaitAdvisoryWaiter(t, db)

			now := time.Now().UTC()
			if err := first.Grants().Save(ctx, &store.Grant{ID: "g", Subject: "s", ClientID: "c", CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatalf("Save: %v", err)
			}
			if err := first.Commit(); err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if err := <-found; err != nil {
				t.Errorf("the transaction that waited: %v, want the grant of the first", err)
			}
		})
	}
}

// awaitAdvisoryWaiter returns once a session of db waits for an advisory lock.
func awaitAdvisoryWaiter(t *testing.T, db *databasesql.DB) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
WHERE d.datname = current_database() AND l.locktype = 'advisory' AND NOT l.granted`).Scan(&n); err != nil {
			t.Fatalf("pg_locks: %v", err)
		}
		if n > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no transaction waits for the pair")
}
