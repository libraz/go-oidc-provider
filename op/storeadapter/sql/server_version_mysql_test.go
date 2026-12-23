//go:build testcontainers

package oidcsql_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestMySQL_RefusesAnUnsupportedServer runs the adapter against servers whose
// parser lacks the row alias its upserts use. The images are test-time
// containers only: nothing they contain is linked or redistributed.
func TestMySQL_RefusesAnUnsupportedServer(t *testing.T) {
	t.Parallel()

	for image, version := range map[string]string{
		"mysql:8.0.19":   "8.0.19",
		"mariadb:11.4.5": "11.4.5-MariaDB",
	} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			db := newMySQLServerDBFactory(t, image, false)(t)
			s, err := oidcsql.New(db, oidcsql.MySQL())
			if err != nil {
				t.Fatalf("oidcsql.New: %v", err)
			}
			_, newErr := op.New(testkit.MinimalOptions(t, op.WithStore(s), op.WithUserStore(inmem.New().Users()))...)
			for call, err := range map[string]error{
				"Migrate": s.Migrate(t.Context()), "ValidateSchema": s.ValidateSchema(t.Context()), "op.New": newErr,
			} {
				if err == nil || !strings.Contains(err.Error(), "server version "+version) {
					t.Errorf("%s = %v, want a refusal that names version %s", call, err, version)
				}
			}
		})
	}
}
