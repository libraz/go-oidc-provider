//go:build testcontainers

package oidcsql_test

import (
	"strings"
	"testing"
)

// TestMySQL_ClientsColumnIsAddedInstantly pins what schema/MIGRATIONS.md says
// of the v1.6.0 clients column: MySQL refuses ALGORITHM=INSTANT for a
// statement that would copy or rebuild the table.
func TestMySQL_ClientsColumnIsAddedInstantly(t *testing.T) {
	t.Parallel()
	e := mysqlEngine(t)
	db := e.openDB(t)
	s := e.newStore(t, db)
	e.applyThrough(t, s, db, latestVersion-1)
	_, bodies := migrationFiles(t, s)
	altered := 0
	for _, statement := range strings.Split(bodies[latestVersion-1], ";") {
		if !strings.Contains(statement, "userinfo_signed_response_alg") {
			continue
		}
		altered++
		if _, err := db.ExecContext(t.Context(), statement+", ALGORITHM=INSTANT"); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if altered != 1 {
		t.Fatalf("%d statements add the column, want 1", altered)
	}
}
