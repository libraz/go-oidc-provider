//go:build testcontainers

package oidcsql_test

import "testing"

// TestRevokeByClient_ExternalDialects runs the DCR token-retirement capability
// against the same MySQL and PostgreSQL engines covered by the contract gate.
func TestRevokeByClient_ExternalDialects(t *testing.T) {
	t.Parallel()
	t.Run("mysql", func(t *testing.T) {
		t.Parallel()
		testRevokeByClient(t, newMySQLFactory(t)(t))
	})
	t.Run("postgres", func(t *testing.T) {
		t.Parallel()
		testRevokeByClient(t, newPostgresFactory(t)(t))
	})
}
