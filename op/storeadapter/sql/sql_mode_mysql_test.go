//go:build testcontainers

package oidcsql_test

import (
	databasesql "database/sql"
	"errors"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// widestName is the longest client_name the OP registers, in characters of
// four bytes.
var widestName = strings.Repeat("\U0001F3EA", 255)

func TestPostgres_KeepsAnOverlongValueWhole(t *testing.T) {
	t.Parallel()
	openDB := newPostgresDBFactory(t)
	assertKeepsOverlongName(t, migratedStore(t, openDB(t), oidcsql.Postgres()))
	assertKeepsName(t, migratedStore(t, openDB(t), oidcsql.Postgres()), widestName)
}

// TestMySQL_RefusesANonStrictSession: without a strict mode MySQL cuts an
// over-long value to its column and reports success.
func TestMySQL_RefusesANonStrictSession(t *testing.T) {
	t.Parallel()
	openDB := newMySQLDBFactory(t, false)

	for _, mode := range []string{"", "NO_ENGINE_SUBSTITUTION"} {
		t.Run("refused:"+mode, func(t *testing.T) {
			t.Parallel()
			db := openDB(t)
			setSessionMode(t, db, mode)
			s, err := oidcsql.New(db, oidcsql.MySQL())
			if err != nil {
				t.Fatalf("oidcsql.New: %v", err)
			}
			assertModeRefused(t, "Migrate", s.Migrate(t.Context()), mode)
			var tables int
			if err := db.QueryRowContext(t.Context(),
				"SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()").Scan(&tables); err != nil {
				t.Fatalf("count the tables: %v", err)
			}
			if tables != 0 {
				t.Errorf("the refused Migrate left %d tables", tables)
			}

			setSessionMode(t, db, "STRICT_TRANS_TABLES")
			if err := s.Migrate(t.Context()); err != nil {
				t.Fatalf("Migrate in strict mode: %v", err)
			}
			setSessionMode(t, db, mode)
			assertModeRefused(t, "ValidateSchema", s.ValidateSchema(t.Context()), mode)
			_, err = op.New(testkit.MinimalOptions(t, op.WithStore(s), op.WithUserStore(inmem.New().Users()))...)
			assertModeRefused(t, "op.New", err, mode)
		})
	}

	for _, mode := range []string{"STRICT_TRANS_TABLES", "STRICT_ALL_TABLES", "TRADITIONAL"} {
		t.Run("accepted:"+mode, func(t *testing.T) {
			t.Parallel()
			db := openDB(t)
			setSessionMode(t, db, mode)
			s := migratedStore(t, db, oidcsql.MySQL())
			assertKeepsName(t, s, widestName)
			err := s.RegisterClient(t.Context(), &store.Client{ID: "long-name", ClientName: overlongName})
			var refused *mysqldriver.MySQLError
			if !errors.As(err, &refused) || refused.Number != 1406 {
				t.Errorf("RegisterClient = %v, want MySQL error 1406", err)
			}
			if client, err := s.Clients().GetClient(t.Context(), "long-name"); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("GetClient = %+v, %v; want nothing stored", client, err)
			}
		})
	}
}

// setSessionMode keeps db on one connection, so the mode holds for every
// statement that follows.
func setSessionMode(t *testing.T, db *databasesql.DB, mode string) {
	t.Helper()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(t.Context(), "SET SESSION sql_mode = '"+mode+"'"); err != nil {
		t.Fatalf("set sql_mode %q: %v", mode, err)
	}
}

func assertModeRefused(t *testing.T, call string, err error, mode string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s accepted sql_mode %q", call, mode)
		return
	}
	for _, want := range []string{`sql_mode "` + mode + `"`, "STRICT_TRANS_TABLES", "DSN"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s = %q, want it to name %s", call, err, want)
		}
	}
}
