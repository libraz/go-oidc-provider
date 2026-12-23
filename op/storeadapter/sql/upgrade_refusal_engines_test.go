//go:build testcontainers

package oidcsql_test

import (
	"testing"

	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

func TestPostgres_RefusesTheV1_5Schema(t *testing.T) {
	t.Parallel()
	assertV15SchemaRefused(t, postgresEngine(t).openDB(t), oidcsql.Postgres())
}

func TestMySQL_RefusesTheV1_5Schema(t *testing.T) {
	t.Parallel()
	assertV15SchemaRefused(t, mysqlEngine(t).openDB(t), oidcsql.MySQL())
}
