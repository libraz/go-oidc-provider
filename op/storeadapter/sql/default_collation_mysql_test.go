//go:build testcontainers

package oidcsql_test

import (
	"errors"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestMySQL_DatabaseDefaultCollation builds the schema on databases whose
// default is not MySQL's own. The startup check looks at the pinned columns
// only, so it passes on each. A default without utf8mb4 cannot hold every
// client name, and such a write fails rather than storing an altered one.
func TestMySQL_DatabaseDefaultCollation(t *testing.T) {
	t.Parallel()
	openDB := newMySQLDBFactory(t, false)

	for _, tc := range []struct {
		charset, collation string
		holdsAllText       bool
	}{
		{"utf8mb4", "utf8mb4_0900_as_cs", true},
		{"utf8mb4", "utf8mb4_bin", true},
		{"utf8mb3", "utf8mb3_general_ci", false},
	} {
		t.Run(tc.collation, func(t *testing.T) {
			t.Parallel()
			db := openDB(t)
			if _, err := db.ExecContext(t.Context(),
				"ALTER DATABASE CHARACTER SET "+tc.charset+" COLLATE "+tc.collation); err != nil {
				t.Fatalf("set the default collation: %v", err)
			}
			s, err := oidcsql.New(db, oidcsql.MySQL())
			if err != nil {
				t.Fatalf("oidcsql.New: %v", err)
			}
			if err := s.Migrate(t.Context()); err != nil {
				t.Fatalf("Migrate: %v", err)
			}
			if err := s.ValidateSchema(t.Context()); err != nil {
				t.Fatalf("ValidateSchema: %v", err)
			}
			var got string
			if err := db.QueryRowContext(t.Context(), `SELECT COLLATION_NAME FROM information_schema.COLUMNS
				WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'oidc_interactions' AND COLUMN_NAME = 'id'`).Scan(&got); err != nil {
				t.Fatalf("read the collation of oidc_interactions.id: %v", err)
			}
			if got != tc.collation {
				t.Errorf("oidc_interactions.id has collation %s, want the database default %s", got, tc.collation)
			}

			const name = "Shop \U0001F3EA"
			err = s.RegisterClient(t.Context(), &store.Client{ID: "shop", ClientName: name})
			client, findErr := s.Clients().GetClient(t.Context(), "shop")
			if !tc.holdsAllText {
				// 3988 is MySQL's "conversion impossible for parameter": a plain fault,
				// which the OP answers as a server error.
				var refused *mysqldriver.MySQLError
				if !errors.As(err, &refused) || refused.Number != 3988 {
					t.Errorf("RegisterClient = %v, want MySQL error 3988", err)
				}
				if !errors.Is(findErr, store.ErrNotFound) {
					t.Errorf("GetClient = %+v, %v; want nothing stored", client, findErr)
				}
				return
			}
			if err != nil || findErr != nil {
				t.Fatalf("RegisterClient = %v, GetClient error = %v", err, findErr)
			}
			if client.ClientName != name {
				t.Errorf("client name = %q, want %q", client.ClientName, name)
			}
		})
	}
}
