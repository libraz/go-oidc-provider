package oidcsql_test

import (
	databasesql "database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// filledTable is one table with a row written before a migration.
type filledTable struct {
	name    string
	columns []string
	row     []string
}

type filledTables []filledTable

// fillEveryTable writes one row with a value in every column of every table
// columnsQuery lists as "table column type".
func fillEveryTable(t *testing.T, db *databasesql.DB, columnsQuery string, numbered bool) filledTables {
	t.Helper()

	rows, err := db.QueryContext(t.Context(), columnsQuery)
	if err != nil {
		t.Fatalf("list columns: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var tables filledTables
	values := map[string][]any{}
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		parts := strings.SplitN(line, " ", 3)
		table, column, kind := parts[0], parts[1], strings.ToLower(parts[2])
		if len(tables) == 0 || tables[len(tables)-1].name != table {
			tables = append(tables, filledTable{name: table})
		}
		last := &tables[len(tables)-1]
		last.columns = append(last.columns, column)
		values[table] = append(values[table], sampleValue(column, kind))
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list columns: %v", err)
	}
	if len(tables) == 0 {
		t.Fatal("no table to fill")
	}
	for i := range tables {
		table := &tables[i]
		marks := make([]string, len(table.columns))
		for n := range marks {
			marks[n] = "?"
			if numbered {
				marks[n] = fmt.Sprintf("$%d", n+1)
			}
		}
		insert := strings.NewReplacer(
			"{table}", table.name, "{columns}", strings.Join(table.columns, ", "), "{marks}", strings.Join(marks, ", "),
		).Replace("INSERT INTO {table} ({columns}) VALUES ({marks})")
		if _, err := db.ExecContext(t.Context(), insert, values[table.name]...); err != nil {
			t.Fatalf("fill %s: %v", table.name, err)
		}
		table.row = table.read(t, db)
	}
	return tables
}

func sampleValue(column, kind string) any {
	switch {
	case strings.Contains(kind, "json"):
		return `["` + column + `"]`
	case strings.Contains(kind, "blob"), strings.Contains(kind, "bytea"), strings.Contains(kind, "binary"):
		return []byte{0, 0xff, 'b'}
	case strings.Contains(kind, "int"):
		return 1
	default:
		return column[:min(len(column), 16)]
	}
}

// read returns the table's only row, restricted to the columns it was filled
// with.
func (f filledTable) read(t *testing.T, db *databasesql.DB) []string {
	t.Helper()

	cells := make([]any, len(f.columns))
	targets := make([]any, len(f.columns))
	for i := range cells {
		targets[i] = &cells[i]
	}
	if err := db.QueryRowContext(t.Context(),
		"SELECT "+strings.Join(f.columns, ", ")+" FROM "+f.name).Scan(targets...); err != nil {
		t.Fatalf("read %s: %v", f.name, err)
	}
	out := make([]string, len(cells))
	for i, cell := range cells {
		if raw, ok := cell.([]byte); ok {
			cell = string(raw)
		}
		out[i] = fmt.Sprintf("%s=%v", f.columns[i], cell)
	}
	return out
}

func (f filledTables) assertUnchanged(t *testing.T, db *databasesql.DB) {
	t.Helper()

	for _, table := range f {
		if got := table.read(t, db); !slices.Equal(got, table.row) {
			t.Errorf("%s row changed\nbefore: %q\nafter:  %q", table.name, table.row, got)
		}
	}
}

// assertUsernamesExact checks the unique username index over the row
// [fillEveryTable] wrote: the same name is taken, one differing only by a
// trailing space or by case is not.
func assertUsernamesExact(t *testing.T, s *oidcsql.Store) {
	t.Helper()

	put := func(subject, username string) error {
		return s.PutUserWithPassword(t.Context(), &store.User{Subject: subject}, username, []byte("hash"))
	}
	if err := put("other", "username"); !errors.Is(err, store.ErrAlreadyExists) {
		t.Errorf("taken username after the migration: want ErrAlreadyExists, got %v", err)
	}
	for i, username := range []string{"username ", "Username"} {
		if err := put(fmt.Sprintf("distinct-%d", i), username); err != nil {
			t.Errorf("username %q after the migration: %v", username, err)
		}
	}
}

func TestMigrate_KeepsTheRowsOfThePreviousLevelSQLite(t *testing.T) {
	t.Parallel()

	db, err := databasesql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "rows.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := oidcsql.New(db, oidcsql.SQLite())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	files, err := fs.Glob(s.Migrations(), "*.up.sql")
	if err != nil {
		t.Fatalf("list migrations: %v", err)
	}
	slices.Sort(files)
	previous := len(files) - 1
	for _, name := range files[:previous] {
		body, err := fs.ReadFile(s.Migrations(), name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if _, err := db.ExecContext(t.Context(), string(body)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	filled := fillEveryTable(t, db, `SELECT m.name || ' ' || c.name || ' ' || c.type
		FROM sqlite_master m JOIN pragma_table_info(m.name) c
		WHERE m.type = 'table' AND m.name LIKE 'oidc_%' ORDER BY m.name, c.cid`, false)
	for _, statement := range []string{
		"CREATE TABLE oidc_schema_migrations (version uint64, dirty bool)",
		"CREATE UNIQUE INDEX oidc_schema_migrations_version_unique ON oidc_schema_migrations (version)",
		fmt.Sprintf("INSERT INTO oidc_schema_migrations (version, dirty) VALUES (%d, false)", previous),
	} {
		if _, err := db.ExecContext(t.Context(), statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	filled.assertUnchanged(t, db)
	assertUsernamesExact(t, s)
}
