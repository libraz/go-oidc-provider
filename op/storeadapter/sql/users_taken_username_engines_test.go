//go:build testcontainers

package oidcsql_test

import "testing"

func TestPostgres_PutUserWithPasswordKeepsUsernameOwner(t *testing.T) {
	t.Parallel()
	runTakenUsername(t, newPostgresFactory(t))
}

func TestMySQL_PutUserWithPasswordKeepsUsernameOwner(t *testing.T) {
	t.Parallel()
	runTakenUsername(t, newMySQLFactory(t))
}
