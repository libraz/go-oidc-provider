// Package oidcsql is the SQL storage adapter for go-oidc-provider. It
// implements every substore declared in
// [github.com/libraz/go-oidc-provider/op/store] against a [database/sql]
// handle, supports SQLite, MySQL 8.0.20+ and PostgreSQL 14+, and is
// published as a sub-module so its driver dependencies do not bleed
// into the host module's go.sum. The package is named oidcsql rather
// than after its directory so it does not shadow [database/sql].
//
// # Backends
//
// The package ships three [Dialect] values — [SQLite], [MySQL],
// [Postgres] — that capture the per-engine SQL syntax differences the
// adapter needs (placeholder syntax, upsert clause, column types). Open
// a *sql.DB with the driver of your choice and pass it to [New]
// together with the matching dialect:
//
//	db, _ := sql.Open("sqlite", "file:oidc.db?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
//	store, err := oidcsql.New(db, oidcsql.SQLite())
//
// On SQLite busy_timeout is how many milliseconds a write waits for another
// writer before it fails with SQLITE_BUSY.
//
// The adapter does not import any specific driver itself; the embedder
// chooses which driver registers with database/sql. The default test
// suite uses modernc.org/sqlite (CGO-free); the testcontainers-gated
// suite (run with `go test -tags=testcontainers ./...`) boots
// MySQL 8.4 and PostgreSQL 16 containers via Docker and runs the
// same contract harness against them, exercising the canonical
// drivers github.com/go-sql-driver/mysql and
// github.com/jackc/pgx/v5/stdlib. The suite passes on MySQL 8.0.20
// and 8.4 and on PostgreSQL 14, 15 and 16. CI runs it on MySQL 8.4 and on
// PostgreSQL 14 and 16, and the schema tests on MySQL 8.0.20 as well.
// Production embedders may substitute alternative drivers provided they
// speak the same wire dialect.
//
// On PostgreSQL every transaction of the store runs READ COMMITTED, whatever
// default_transaction_isolation says.
//
// # Schema
//
// The schema is defined by the migration files under
// schema/migrations/<dialect>, one per release in golang-migrate form.
// [Store.Migrate] creates or upgrades the database by applying them in
// order and recording the version in the table <prefix>schema_migrations
// (oidc_schema_migrations by default; the "schema_migrations" [WithNaming]
// key renames it), laid out as golang-migrate's own
// version table. Call it from a deploy job with a context long enough
// for the DDL. A team that runs golang-migrate instead applies the files
// [Store.Migrations] returns, with any [WithTablePrefix] and [WithNaming]
// applied, and can point x-migrations-table at the same table to continue
// where Migrate stopped. A database that has the adapter's tables but no
// version table is recorded automatically when it matches the current
// release; otherwise Migrate changes nothing and the error gives the
// INSERT that records its release. schema/MIGRATIONS.md covers recovery,
// locking and each release's changes.
//
// [Store.Schema] and schema/{sqlite,mysql,postgres}/v1.sql are the
// reference for the complete current schema, for diff review; they are not
// a way to create a database. op.New checks at construction, without
// creating anything, that the tables and required columns the configuration
// uses exist; [Store.ValidateSchema] checks every table, for a CI or deploy
// gate. schema/TABLES.md lists what each table holds, when op.New checks
// it, and why a few tables must exist even while they stay empty. Run
// against an empty database, op.New names every table the configuration
// needs in one error. Create every table, including those a configuration
// never reaches; such a table stays empty. The release migrations alter
// tables of optional features, so a database that omitted them cannot
// apply later migrations.
//
// # Collations on MySQL
//
// Keys chosen outside the OP or sent back to it by a client or a browser, and
// the columns that refer to one, are pinned to utf8mb4_0900_bin. They match byte
// for byte, letter case and trailing spaces included, as on the other engines.
//
// oidc_users.username is one of them: this adapter stores and compares a username
// as it is given, so lower-case or trim it on both sides if your users expect it.
//
// Digests and the other IDs the OP generates, such as the jti of an access
// token, keep the database default.
//
// Create the database with CHARACTER SET utf8mb4; its collation is free to
// choose. The schema checks look at the pinned columns only, so a database
// with a narrower default such as utf8mb3 passes them, and a request that
// stores a character it cannot hold, an emoji in a client_name for example,
// then fails.
//
// # Strict mode on MySQL
//
// The session's sql_mode must contain STRICT_TRANS_TABLES or
// STRICT_ALL_TABLES, as MySQL's default does. Without either, MySQL cuts an
// over-long client_id, subject or hash to its column and reports success.
// op.New, [Store.Migrate] and [Store.ValidateSchema] refuse such a session.
// They read the mode of one pooled connection, when they run: a mode the
// application sets on single connections, or changes later, is not seen.
//
// # Users
//
// An application with its own users table keeps it: it passes its own
// store.UserPasswordStore to op.PrimaryPassword, the OP reads claims from
// that store, and oidc_users stays empty. oidc_users, [Store.PutUser],
// [Store.PutUserWithPassword] and [Store.UserPasswords] serve a deployment
// with no users table of its own.
//
// # Naming overrides
//
// Every table name carries the prefix "oidc_" by default.
// [WithTablePrefix] replaces it for all tables at once, which is how an
// OP shares a database or schema with an application whose tables would
// otherwise collide; the empty prefix drops it:
//
//	store, err := oidcsql.New(db, oidcsql.Postgres(), oidcsql.WithTablePrefix("sso_"))
//
// [WithNaming] accepts a map of logical → physical identifier rewrites
// for individual tables, applied on top of the prefix and overriding it
// outright, so embedders that already own a "clients" table can graft
// the OP onto a different name without forking the schema. The prefix
// and the overrides reach the same places: queries, [Store.Schema],
// [Store.Migrations], [Store.Migrate], the schema checks and [Store.GC].
// The DDL is renamed by replacing each default "oidc_" table name, longest
// first, wherever it occurs as a substring; that is how an index name such as
// idx_oidc_sessions_expires follows its table. New rejects a configuration
// under which a table or an index name exceeds 63 bytes. Identifiers
// are plain identifiers, never schema-qualified (on PostgreSQL, select a
// non-public schema through the connection's search_path), and are
// validated against the SQL standard regular identifier grammar
// by [validateIdentifier] (a byte-walking ASCII validator — no regex)
// before any query is built; values that fail validation cause [New]
// to return an error. The validator is one of six defence layers
// against identifier injection: see queries.go and the package's
// ast_audit_test.go / queries_test.go for the rest.
//
// # Transactions
//
// The adapter implements [store.Transactional]. A [store.Tx] obtained
// from [Store.BeginTx] holds a single underlying [database/sql.Tx]
// which is shared by every substore handle the Tx returns. Commit /
// Rollback finalise the underlying transaction; every later call
// through the handle — a lookup as much as a write, and a second Commit
// — fails with an error satisfying errors.Is(err,
// [store.ErrTxRequired]). The driver's own database/sql.ErrTxDone is
// translated to it so a retained handle is distinguishable from a
// transport fault rather than being retried as one.
//
// # Retention
//
// Most OP tables hold short-lived rows, and nothing in the request path
// deletes them once they expire: an authorization code that was never
// redeemed, a PAR record whose client walked away, an interaction the
// user abandoned, a session that timed out, and the rotation record
// behind a refresh token nobody redeemed all stay on disk, as do
// expired access-token records, revocation tombstones and consumed-JTI
// markers. One authorization request writes one row, and an
// unauthenticated caller can drive that loop, so a deployment that never
// reclaims them grows until the disk or the index does. Operating this
// adapter includes scheduling the reclamation.
//
// [Store.GC] is the entry point. It deletes expired authorization
// codes, PAR records, interactions, sessions, refresh-token rotation
// records, access-token registry rows, opaque access tokens, grant
// revocations, consumed JTIs, device codes and CIBA requests in one call,
// returns per-table counts as
// [GCStats], and runs on the *sql.DB the Store already holds — a cron
// job or worker needs nothing but a handle to the same Store. The
// adapter starts no goroutine of its own: when the sweep runs, how
// often, and on which replica are the embedder's decisions, not the
// library's.
//
//	stats, err := store.GC(ctx, time.Now())
//
// Passing an earlier cutoff keeps a grace window; rows whose expires_at
// is zero opt out of the sweep entirely.
//
// [Store.RunGC] schedules it: it sweeps once at once and then every
// interval until its context is done, blocking the calling goroutine.
//
//	go func() {
//		if err := store.RunGC(ctx, time.Hour, report); err != nil {
//			log.Print(err)
//		}
//	}()
//
// Running GC on one replica is sufficient. Sweeps running concurrently on
// several replicas are safe, because the DELETEs are idempotent; they only
// repeat each other's work. A sweep deletes in small batches and commits each
// one, so it can be given a deadline: one that is cut short keeps what it
// deleted, and the next call goes on from there.
//
// The eleven sweeps do not cost the same. Ten are range scans on
// expires_at; the refresh-token one also looks up the grant of every expired
// record, because a rotation record stays needed until every refresh token
// issued under its grant has expired (see [Store.GC] for why). It reads the
// records it keeps on every sweep, so size the schedule against that table.
//
// The access-token, opaque access-token and grant-revocation substores
// (three of the eleven sweeps) also expose a GC method of their own, for a
// caller that wants to reclaim one table on a separate schedule; Store.GC
// already covers them, so a schedule need not add them twice. The device-code
// and CIBA substores have the same method, which their interfaces do not
// declare: assert the substore to interface{ GC(context.Context, time.Time)
// (int, error) }. The consumed-JTI GC is reachable only through Store.GC.
//
// Nothing else deletes an expired row of these tables. In particular, saving a
// device code or a CIBA request removes only an expired row that holds the
// same key, so the two tables grow until GC runs.
//
// The tables GC does not sweep clean up differently:
//
//   - email_otps holds one row per subject: a new challenge overwrites a
//     row past its retention horizon, and the row is otherwise removed
//     only by EmailOTPs().Delete, so the table is bounded by the number of
//     subjects.
//   - initial_access_tokens are issued by the embedder; a token past its
//     use ceiling or expiry stays until the embedder deletes it.
//   - registration_access_tokens holds one row per dynamically registered
//     client and is deleted with that client's registration (RFC 7592).
//   - ssf_events is swept by the Shared Signals worker, which calls
//     DeleteExpired hourly; ssf_streams rows live until the stream is
//     deleted.
//   - totp_secrets, passkeys, recovery_codes, authn_lockouts, users,
//     clients and op_metadata are durable by design: rows end through
//     their store's Delete (or never), not through expiry.
//
// Every table any of those sweeps deletes from carries an index on
// expires_at in the reference DDL, as does the grants table on
// client_id for the cascade a client deletion runs. Without them the
// sweep scans, and on MySQL an unindexed DELETE locks the rows it
// examines rather than the rows it removes — so the reclamation job
// contends with live traffic in proportion to the backlog it exists to
// clear. Embedders who applied the DDL before these indexes shipped
// should add them: re-running the SQLite or PostgreSQL schema picks
// them up, while MySQL declares indexes inside CREATE TABLE and so
// needs an explicit ALTER TABLE on an existing database.
//
// # Cardinality and PII
//
// The adapter never logs row content. Errors returned to the caller
// are wrapped through the sentinels declared in
// [github.com/libraz/go-oidc-provider/op/store] so that callers can
// switch on them with [errors.Is] without needing driver-specific
// knowledge.
package oidcsql
