//go:build testcontainers

package oidcsql_test

import "testing"

func TestPostgres_UsernameMatchesItsOwnSpellingOnly(t *testing.T) {
	t.Parallel()
	runUsernameSpelling(t, newPostgresFactory(t))
}

func TestMySQL_UsernameMatchesItsOwnSpellingOnly(t *testing.T) {
	t.Parallel()
	runUsernameSpelling(t, newMySQLFactory(t))
}
