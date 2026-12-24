package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// refuseWrites makes every {event} on {table} fail the way SQLite refuses a
// transaction that lost to another one.
const refuseWrites = "CREATE TRIGGER refuse BEFORE {event} ON {table} BEGIN SELECT RAISE(ROLLBACK, 'database is locked'); END"

// TestSQLite_TransactionAnswersALockConflict: whichever call the engine gives
// the transaction up in, the caller learns that running it again can help.
func TestSQLite_TransactionAnswersALockConflict(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	later := now.Add(time.Hour)
	for _, tc := range []struct {
		name, event, table string
		write              func(ctx context.Context, tx store.Tx) error
	}{
		{"code", "INSERT", "oidc_authorization_codes", func(ctx context.Context, tx store.Tx) error {
			return tx.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{ID: "x", ClientID: "c", Subject: "s", CreatedAt: now, ExpiresAt: later})
		}},
		{"grant", "INSERT", "oidc_grants", func(ctx context.Context, tx store.Tx) error {
			return tx.Grants().Save(ctx, &store.Grant{ID: "x", ClientID: "c", Subject: "s", CreatedAt: now, UpdatedAt: now})
		}},
		{"refresh token", "INSERT", "oidc_refresh_tokens", func(ctx context.Context, tx store.Tx) error {
			return tx.RefreshTokens().Save(ctx, guardRefresh(now, "x", nil))
		}},
		{"pushed request", "INSERT", "oidc_par_records", func(ctx context.Context, tx store.Tx) error {
			return tx.PushedAuthRequests().Save(ctx, &store.PushedAuthRequest{URI: "x", ClientID: "c", CreatedAt: now, ExpiresAt: later})
		}},
		{"access token", "INSERT", "oidc_access_tokens", func(ctx context.Context, tx store.Tx) error {
			return tx.AccessTokens().Register(ctx, store.AccessTokenRecord{JTI: "x", ClientID: "c", Subject: "s", GrantID: "g", IssuedAt: now, ExpiresAt: later})
		}},
		{"opaque access token", "INSERT", "oidc_opaque_access_tokens", func(ctx context.Context, tx store.Tx) error {
			return tx.OpaqueAccessTokens().Save(ctx, &store.OpaqueAccessToken{ID: "x", ClientID: "c", Subject: "s", GrantID: "g", IssuedAt: now, ExpiresAt: later})
		}},
		{"grant revocation", "INSERT", "oidc_grant_revocations", func(ctx context.Context, tx store.Tx) error {
			return tx.GrantRevocations().RevokeGrant(ctx, store.GrantTombstone{GrantID: "g", RevokedAt: now, ExpiresAt: later})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := openSQLite(t)
			s := migratedStore(t, db, oidcsql.SQLite())
			exec(t, db, strings.NewReplacer("{event}", tc.event, "{table}", tc.table).Replace(refuseWrites))
			tx, err := s.BeginTx(t.Context())
			if err != nil {
				t.Fatalf("BeginTx: %v", err)
			}
			defer func() { _ = tx.Rollback() }()
			err = tc.write(t.Context(), tx)
			if !errors.Is(err, store.ErrConflict) || !strings.Contains(err.Error(), "database is locked") {
				t.Errorf("the write answered %v, want ErrConflict with the text of the driver", err)
			}
		})
	}
}

// TestSQLite_InternalTransactionHidesALockConflict: outside a transaction
// ErrConflict means that the caller's own values are stale.
func TestSQLite_InternalTransactionHidesALockConflict(t *testing.T) {
	t.Parallel()

	db := openSQLite(t)
	s := migratedStore(t, db, oidcsql.SQLite())
	now := time.Now().UTC()
	if err := s.RefreshTokens().Save(t.Context(), guardRefresh(now, "root", nil)); err != nil {
		t.Fatalf("Save: %v", err)
	}
	exec(t, db, strings.NewReplacer("{event}", "UPDATE", "{table}", "oidc_refresh_tokens").Replace(refuseWrites))
	err := s.RefreshTokens().RevokeChain(t.Context(), "root")
	if err == nil || errors.Is(err, store.ErrConflict) || !strings.Contains(err.Error(), "database is locked") {
		t.Errorf("RevokeChain = %v, want the fault of the driver and no ErrConflict", err)
	}
}

// TestSQLite_CommitRefusedByAReader: without WAL a commit waits for the readers
// of other connections. The refused commit is a conflict, and leaves neither a
// record nor a connection that is still inside the transaction.
func TestSQLite_CommitRefusedByAReader(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dsn := "file:" + t.TempDir() + "/oidc.db?_pragma=journal_mode(DELETE)&_pragma=busy_timeout(100)"
	open := func() *databasesql.DB {
		db, err := databasesql.Open("sqlite", dsn)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	db, other := open(), open()
	s := migratedStore(t, db, oidcsql.SQLite())
	reader, err := other.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin the reader: %v", err)
	}
	defer func() { _ = reader.Rollback() }()
	var n int
	if err := reader.QueryRowContext(ctx, "SELECT COUNT(*) FROM oidc_grants").Scan(&n); err != nil {
		t.Fatalf("read: %v", err)
	}

	save := func() error {
		tx, err := s.BeginTx(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		now := time.Now().UTC()
		if err := tx.Grants().Save(ctx, &store.Grant{ID: "g", ClientID: "c", Subject: "s", CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := save(); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("Commit under a reader = %v, want ErrConflict", err)
	}
	_ = reader.Rollback()
	if _, err := s.Grants().Find(ctx, "g"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the grant of the refused commit: %v, want ErrNotFound", err)
	}
	if err := save(); err != nil {
		t.Errorf("the next transaction on the same connection: %v", err)
	}
}

func exec(t *testing.T, db *databasesql.DB, query string) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}
