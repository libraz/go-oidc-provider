//go:build testcontainers

package oidcsql_test

import "testing"

func TestPostgres_CommitOfAbandonedTransaction(t *testing.T) {
	t.Parallel()
	runCommitOfAbandonedTransaction(t, newPostgresFactory(t))
}

func TestMySQL_CommitOfAbandonedTransaction(t *testing.T) {
	t.Parallel()
	runCommitOfAbandonedTransaction(t, newMySQLFactory(t))
}
