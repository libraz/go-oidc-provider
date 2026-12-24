package oidcsql

import (
	databasesql "database/sql"
	"embed"
	"fmt"
	"path"
	"strconv"
	"strings"
)

//go:embed schema
var schemaFS embed.FS

// Dialect describes the per-engine SQL syntax differences this adapter
// needs. Three values are shipped — [SQLite], [MySQL], [Postgres] — and
// the embedder selects the matching one when calling [New]. The struct
// is intentionally exported but opaque: callers configure it through
// the package-level constructors and never construct it directly.
type Dialect struct {
	name           string
	usesDollar     bool
	upsertConflict bool
	greatest       string
	// groupMinScan marks an engine that answers a GROUP BY over an index's
	// leading columns with a per-group MIN by skipping from group to group
	// (MySQL's skip scan for grouping) rather than reading every row.
	groupMinScan bool
	schema       []byte
}

// Name returns the dialect's stable identifier ("sqlite", "mysql",
// "postgres"). It is exposed for diagnostics and audit logging; the
// adapter itself routes on the unexported fields.
func (d Dialect) Name() string { return d.name }

// SQLite returns the [Dialect] value that targets SQLite via either
// modernc.org/sqlite or mattn/go-sqlite3. Tests in this package use
// the modernc driver so CI does not require CGO; the adapter does not
// inspect the driver name itself.
func SQLite() Dialect {
	return Dialect{
		name:           "sqlite",
		usesDollar:     false,
		upsertConflict: true,
		// SQLite exposes MAX as a scalar (variadic) function distinct
		// from the aggregate; PostgreSQL and MySQL spell the same shape
		// GREATEST. The grant-tombstone upsert uses this to extend
		// ExpiresAt to max(existing, supplied) idempotently.
		greatest: "MAX",
		schema:   mustSchema("sqlite"),
	}
}

// MySQL returns the [Dialect] value that targets MySQL 8.0.20 or newer via
// github.com/go-sql-driver/mysql. MariaDB does not parse the row alias the
// upserts use; [Store.Migrate] and [Store.ValidateSchema] refuse it. They, and
// op.New, also refuse a session whose sql_mode is not strict.
func MySQL() Dialect {
	return Dialect{
		name:           "mysql",
		usesDollar:     false,
		upsertConflict: false,
		greatest:       "GREATEST",
		groupMinScan:   true,
		schema:         mustSchema("mysql"),
	}
}

// Postgres returns the [Dialect] value that targets PostgreSQL 14+
// via github.com/jackc/pgx/v5/stdlib or any other database/sql driver
// that speaks the PostgreSQL frontend protocol.
func Postgres() Dialect {
	return Dialect{
		name:           "postgres",
		usesDollar:     true,
		upsertConflict: true,
		greatest:       "GREATEST",
		schema:         mustSchema("postgres"),
	}
}

func mustSchema(name string) []byte {
	b, err := schemaFS.ReadFile(path.Join("schema", name, "v1.sql"))
	if err != nil {
		panic(fmt.Sprintf("oidcsql: missing embedded schema for %s: %v", name, err)) //nolint:forbidigo // build-time invariant: every dialect's schema is bundled via go:embed; a missing entry is a compile-equivalent bug.
	}
	return b
}

// rebind rewrites a query that uses the portable "?" placeholder into
// the dialect's native form. SQLite and MySQL accept "?" verbatim;
// PostgreSQL requires positional "$N" markers.
func (d Dialect) rebind(query string) string {
	if !d.usesDollar {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 8)
	idx := 0
	for _, r := range query {
		if r == '?' {
			idx++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// upsertOnConflict assembles the dialect-appropriate "insert or
// replace by key" tail. cols is the full INSERT column list, sets is
// the comma-separated assignment list applied on conflict, key is the
// conflicting unique key (PK column name).
func (d Dialect) upsertOnConflict(key, sets string) string {
	if d.upsertConflict {
		return " ON CONFLICT(" + key + ") DO UPDATE SET " + sets
	}
	return " ON DUPLICATE KEY UPDATE " + sets
}

// excludedRef returns the dialect-specific reference to the row that
// would have been inserted, used inside the assignment list of an
// upsert. PostgreSQL/SQLite expose it via the EXCLUDED pseudo-table;
// MySQL uses VALUES(col) pre-8.0.20 and the row alias post-8.0.20.
// The adapter targets MySQL 8.0.20+ so the alias form is used.
func (d Dialect) excludedRef(col string) string {
	if d.upsertConflict {
		return "EXCLUDED." + col
	}
	return "new." + col
}

// existingRef qualifies a target-row column inside an UPSERT expression.
// PostgreSQL and MySQL otherwise consider it ambiguous with the incoming row.
func (d Dialect) existingRef(table, col string) string {
	return table + "." + col
}

// upsertAlias returns the row alias clause appended after VALUES on
// MySQL and an empty string on the other engines. MySQL 8.0.20+
// supports `INSERT ... VALUES (...) AS new ON DUPLICATE KEY UPDATE
// col = new.col`, replacing the deprecated VALUES(col) function.
func (d Dialect) upsertAlias() string {
	if d.upsertConflict {
		return ""
	}
	return " AS new"
}

// upsertDoNothingQualified accepts the target table name for MySQL's
// self-assignment spelling, where the incoming-row alias makes the RHS
// ambiguous when it is left unqualified.
//
// It suits an idempotent write whose caller does not care which of the
// two arms ran. A caller that does care MUST NOT read the answer out of
// the affected-row count: MySQL's arm is a self-assignment, so it
// changes nothing, and a connection that counts matched rather than
// changed rows (CLIENT_FOUND_ROWS) reports it exactly as it reports a
// fresh insert. A conditional write whose outcome is load-bearing
// carries no conflict clause at all and reads the engine's duplicate-key
// refusal instead.
func (d Dialect) upsertDoNothingQualified(key, table string) string {
	if d.upsertConflict {
		return " ON CONFLICT(" + key + ") DO NOTHING"
	}
	right := key
	if table != "" {
		right = table + "." + key
	}
	return " ON DUPLICATE KEY UPDATE " + key + " = " + right
}

// forUpdate returns the row-locking suffix the guarded rotation Save
// appends to its parent re-check SELECT so a concurrent chain
// revocation and the rotation cannot both miss each other (RFC 9700
// §2.2.2). PostgreSQL and MySQL take a "FOR UPDATE" row lock so the
// re-check serialises against RevokeChain's parent UPDATE: whichever
// transaction locks the parent row first forces the other to observe
// its outcome. SQLite has no row-level FOR UPDATE, but its transactions
// serialise writers at the database level once the rotation's INSERT
// has taken the write lock, so the empty suffix is already race-free
// there.
func (d Dialect) forUpdate() string {
	if d.name == "sqlite" {
		return ""
	}
	return " FOR UPDATE"
}

// deleteBatch returns the DELETE that takes the rows of table matching expired
// from the earliest expires_at on. The row limit is the last bind, after those
// of expired; [deleteInBatches] adds it. MySQL refuses a LIMIT inside
// an IN subquery, and the key makes its order total, so a statement-based
// replica deletes the same rows. PostgreSQL passes over rows another sweep
// holds, because two that lock overlapping batches could deadlock, and the
// ARRAY keeps the plan from evaluating the limited subquery more than once.
func (d Dialect) deleteBatch(table, key, expired string) string {
	rows := " WHERE " + expired + " ORDER BY expires_at"
	switch d.name {
	case "mysql":
		return "DELETE FROM " + table + rows + ", " + key + " LIMIT ?"
	case "postgres":
		return "DELETE FROM " + table + " WHERE " + key + " = ANY(ARRAY(SELECT " + key + " FROM " + table +
			rows + " LIMIT ? FOR UPDATE SKIP LOCKED))"
	default:
		return "DELETE FROM " + table + " WHERE " + key + " IN (SELECT " + key + " FROM " + table +
			rows + " LIMIT ?)"
	}
}

// serializesTransactions reports whether the adapter has to admit one
// transaction at a time on this engine.
//
// The rule [Dialect.forUpdate] relies on covers a transaction that
// writes first. A read-amend-write cycle — which is what
// [store.GrantStore.Save] is documented to be, and what a repeat
// authorization runs — reads first, and SQLite cannot then give it the
// write lock while any other connection is still reading: it refuses
// the write outright rather than making it wait, because waiting would
// deadlock. Several such cycles retrying in step starve one another
// indefinitely, and "every writer is refused, forever" is neither of
// the two answers the store contract permits.
//
// Admitting one transaction at a time supplies the row lock the engine
// has none of, and costs no throughput: SQLite already allows a single
// writer. The gate is per-process, which matches the deployment shape
// this adapter's SQLite support targets — one process against one file.
// PostgreSQL and MySQL take a real row lock and need nothing here.
func (d Dialect) serializesTransactions() bool { return d.name == "sqlite" }

// txOptions fixes the isolation level on PostgreSQL. A transaction that waited
// for a lock reads again to see what the holder committed, and under a stricter
// default of the server that read would still answer from before the wait.
func (d Dialect) txOptions() *databasesql.TxOptions {
	if d.name != "postgres" {
		return nil
	}
	return &databasesql.TxOptions{Isolation: databasesql.LevelReadCommitted}
}

// greatestExpr returns the dialect-appropriate two-argument max-of
// scalar expression. SQLite exposes MAX as a variadic scalar function;
// PostgreSQL and MySQL spell the same shape GREATEST. The grant
// tombstone upsert uses this to extend ExpiresAt to max(existing,
// supplied) without losing the original RevokedAt.
func (d Dialect) greatestExpr(a, b string) string {
	return d.greatest + "(" + a + ", " + b + ")"
}

// latestExpiryExpr renders the later of two expiry columns, where 0 means
// the row never expires and so outlasts every other value.
func (d Dialect) latestExpiryExpr(a, b string) string {
	return "CASE WHEN " + a + " = 0 OR " + b + " = 0 THEN 0 ELSE " + d.greatestExpr(a, b) + " END"
}
