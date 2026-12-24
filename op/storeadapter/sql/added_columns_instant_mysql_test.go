//go:build testcontainers

package oidcsql_test

import (
	"strings"
	"testing"
)

// TestMySQL_AddedColumnsAreInstant pins what schema/MIGRATIONS.md says of the
// v1.6.0 columns on the clients, refresh tokens and opaque access tokens:
// MySQL refuses ALGORITHM=INSTANT for a statement that would copy or rebuild
// the table.
func TestMySQL_AddedColumnsAreInstant(t *testing.T) {
	t.Parallel()
	onSupportedMySQL(t, testAddedColumnsAreInstant)
}

func testAddedColumnsAreInstant(t *testing.T, image string) { //nolint:thelper // a test body: a failure names its own line.
	e := mysqlServerEngine(t, image)
	db := e.openDB(t)
	s := e.newStore(t, db)
	e.applyThrough(t, s, db, latestVersion-1)
	_, bodies := migrationFiles(t, s)
	altered := 0
	for _, statement := range strings.Split(bodies[latestVersion-1], ";") {
		if !strings.Contains(statement, "userinfo_signed_response_alg") && !strings.Contains(statement, "issued_subject") {
			continue
		}
		altered++
		if _, err := db.ExecContext(t.Context(), statement+", ALGORITHM=INSTANT"); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if altered != 3 {
		t.Fatalf("%d statements add a column, want 3", altered)
	}
}
