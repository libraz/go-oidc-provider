//go:build testcontainers

package oidcsql_test

import "testing"

func TestMySQL_EmbedderText(t *testing.T) {
	t.Parallel()
	runEmbedderText(t, newMySQLFactory(t))
}

func TestPostgres_EmbedderText(t *testing.T) {
	t.Parallel()
	runEmbedderText(t, newPostgresFactory(t))
}
