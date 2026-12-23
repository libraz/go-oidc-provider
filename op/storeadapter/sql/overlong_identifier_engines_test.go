//go:build testcontainers

package oidcsql_test

import "testing"

func TestPostgres_OverlongIdentifiersAreUnknown(t *testing.T) {
	t.Parallel()
	runOverlongIdentifiers(t, newPostgresFactory(t))
}

func TestMySQL_OverlongIdentifiersAreUnknown(t *testing.T) {
	t.Parallel()
	runOverlongIdentifiers(t, newMySQLFactory(t))
}
