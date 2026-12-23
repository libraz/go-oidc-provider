package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"io/fs"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

func TestSQLite_RefusesTheV1_5Schema(t *testing.T) {
	t.Parallel()
	assertV15SchemaRefused(t, openSQLite(t), oidcsql.SQLite())
}

// assertV15SchemaRefused pins that a configuration without device or CIBA
// grants does not start on the v1.5.0 schema, that the error names the
// missing clients column and its migration, and that applying it is enough.
func assertV15SchemaRefused(t *testing.T, db *databasesql.DB, dialect oidcsql.Dialect) {
	t.Helper()
	s, err := oidcsql.New(db, dialect)
	if err != nil {
		t.Fatalf("oidcsql.New: %v", err)
	}
	files, err := fs.Glob(s.Migrations(), "*.up.sql")
	if err != nil {
		t.Fatalf("Migrations: %v", err)
	}
	apply := func(after, through string) {
		t.Helper()
		for _, name := range files {
			if name <= after || name > through {
				continue
			}
			body, err := fs.ReadFile(s.Migrations(), name)
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			if _, err := db.ExecContext(t.Context(), string(body)); err != nil {
				t.Fatalf("apply %s: %v", name, err)
			}
		}
	}
	start := func() error {
		p, err := op.New(testkit.MinimalOptions(t, op.WithStore(s), op.WithUserStore(inmem.New().Users()))...)
		if err == nil {
			t.Cleanup(func() { _ = p.Shutdown(context.Background()) })
		}
		return err
	}
	const v15, v16 = "000006_v1.5.0.up.sql", "000007_v1.6.0.up.sql"

	apply("", v15)
	clients, ok := s.Clients().(store.SchemaValidator)
	if !ok {
		t.Fatalf("%T does not implement store.SchemaValidator", s.Clients())
	}
	started := start()
	for _, check := range []struct {
		name string
		err  error
	}{
		{"op.New", started},
		{"Store.ValidateSchema", s.ValidateSchema(t.Context())},
		{"Clients().ValidateSchema", clients.ValidateSchema(t.Context())},
	} {
		for _, want := range []string{"oidc_clients", "userinfo_signed_response_alg", "apply migration 000007_v1.6.0"} {
			if check.err == nil || !strings.Contains(check.err.Error(), want) {
				t.Errorf("%s on the v1.5.0 schema = %v, want it to contain %q", check.name, check.err, want)
			}
		}
	}
	for _, unused := range []string{"oidc_device_codes", "oidc_ciba_requests"} {
		if started != nil && strings.Contains(started.Error(), unused) {
			t.Errorf("op.New checked %s, which this configuration does not use: %v", unused, started)
		}
	}

	apply(v15, v16)
	if err := start(); err != nil {
		t.Fatalf("op.New after 000007: %v", err)
	}
}
