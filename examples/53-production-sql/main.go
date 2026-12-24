//go:build example

// Example 53 is the production wiring checklist for a SQL-backed OP in
// one place, split by concern so each file can be lifted on its own:
//
//   - main.go: configuration from the environment, the
//     reloadable handler, SIGHUP reload, the retention sweep and a
//     graceful shutdown.
//   - keys.go: the signing key and cookie keys read from a key directory.
//   - users.go: an existing users table with bcrypt hashes behind
//     [op.PrimaryPassword], rewritten as argon2id on each user's next login.
//   - clients.go: the static clients and the sync-clients admin command.
//
// Commands (run to completion and exit instead of serving):
//
//	sync-clients        write the static clients to the store; run before a new version starts
//	check-schema        validate every OP table and index, exit non-zero on a gap (deploy gate)
//	disable-user EMAIL  set disabled_at on the user's row, then revoke the subject's grants
//
// Disabling a user is two steps on purpose: the application's own table
// stops resolving the subject (users.go), and Provider.RevokeSubject ends
// the tokens already issued. Either alone leaves a way in.
//
// SQLite is the default so the example runs without a database server.
// EXAMPLE53_DIALECT=mysql or postgres runs the same wiring on a database
// server: dialect.go holds what differs (driver, oidcsql dialect, the
// users table DDL, and the $1 placeholders PostgreSQL wants in the "?"
// queries of users.go). compose.yaml starts both servers; for example
//
//	docker compose -f examples/53-production-sql/compose.yaml up -d --wait postgres
//	(cd examples/53-production-sql && EXAMPLE53_DIALECT=postgres \
//	  EXAMPLE53_DSN='postgres://oidc:oidc@127.0.0.1:5432/oidc?sslmode=disable' \
//	  EXAMPLE53_MIGRATE=1 GOWORK=off go run -tags example .)
//
// For MySQL use EXAMPLE53_DIALECT=mysql and
// EXAMPLE53_DSN='oidc:oidc@tcp(127.0.0.1:3306)/oidc?parseTime=true&charset=utf8mb4&loc=UTC'.
// Store.Migrate needs no multiStatements=true in the DSN.
//
// Environment:
//
//	EXAMPLE53_ADDR      listen address (default 127.0.0.1:8080)
//	EXAMPLE53_ISSUER    issuer URL (default http://<EXAMPLE53_ADDR>; https behind the ingress in production)
//	EXAMPLE53_KEYS_DIR  key directory (default <os temp dir>/example53-keys)
//	EXAMPLE53_DIALECT   sqlite (default), mysql or postgres
//	EXAMPLE53_DSN       driver DSN: modernc.org/sqlite (default a file in the os temp dir),
//	                    go-sql-driver/mysql or pgx; required for mysql and postgres
//	EXAMPLE53_MIGRATE   1 applies the OP schema and creates the demo users table (the users table is demo-only)
//
// Without EXAMPLE53_MIGRATE the process creates nothing, so the database
// role needs no CREATE privilege; op.New checks that the tables the
// configuration uses exist. A deployment runs Store.Migrate from a deploy
// job or applies Store.Migrations() (op/storeadapter/sql) with its own
// migration tool.
//
// Manual verification:
//
//  1. First run: (cd examples/53-production-sql && EXAMPLE53_MIGRATE=1 GOWORK=off go run -tags example .)
//     The log names the generated key directory; the database is
//     example53.db in the os temp dir.
//  2. Open http://127.0.0.1:8080/oidc/auth?response_type=code&client_id=production-sql-rp&redirect_uri=http://127.0.0.1:8081/callback&scope=openid%20profile%20email&state=s&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
//     and sign in as alice@example.com / alice-password. The log reports
//     that alice's bcrypt hash was rewritten.
//  3. On SQLite: sqlite3 <database file> "SELECT email, substr(password_hash, 1, 10) FROM app_users"
//     shows $argon2id$ for alice and still $2a$ for bob.
//  4. Rotate the cookie key: mv cookie.key cookie-retiring.key, write a new
//     cookie.key with "openssl rand -hex 32", then kill -HUP <pid>. The log
//     reports the reload and alice's session survives it.
//  5. Stop the server, edit the client in clients.go, and run
//     (cd examples/53-production-sql && GOWORK=off go run -tags example . sync-clients)
//     before starting it again; without the sync, startup refuses the edit.
//  6. Gate a deploy on the schema: (cd examples/53-production-sql && GOWORK=off go run -tags example . check-schema)
//     exits non-zero and lists every missing table, column or index.
//  7. (cd examples/53-production-sql && GOWORK=off go run -tags example . disable-user bob@example.com)
//     sets disabled_at on bob's row and revokes his grants; he can no
//     longer sign in. The EXAMPLE53_MIGRATE=1 table of an earlier run lacks
//     the disabled_at column: ALTER TABLE app_users ADD COLUMN disabled_at TEXT.
package main

import (
	"context"
	databasesql "database/sql"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/profile"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

type config struct {
	addr, issuer, keysDir, dsn string
	eng                        engine
	migrate                    bool
}

func loadConfig() (config, error) {
	eng, err := engineFor(envOr("EXAMPLE53_DIALECT", "sqlite"))
	if err != nil {
		return config{}, err
	}
	dsn := os.Getenv("EXAMPLE53_DSN")
	addr := envOr("EXAMPLE53_ADDR", "127.0.0.1:8080")
	dbPath := filepath.Join(os.TempDir(), "example53.db")
	if dsn == "" {
		if eng.name != "sqlite" {
			return config{}, fmt.Errorf("EXAMPLE53_DSN is required for EXAMPLE53_DIALECT=%s", eng.name)
		}
		dsn = "file:" + dbPath + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	}
	return config{
		addr:    addr,
		issuer:  envOr("EXAMPLE53_ISSUER", "http://"+addr),
		keysDir: envOr("EXAMPLE53_KEYS_DIR", filepath.Join(os.TempDir(), "example53-keys")),
		dsn:     dsn,
		eng:     eng,
		migrate: os.Getenv("EXAMPLE53_MIGRATE") == "1",
	}, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

// parseCommand returns the subcommand args name, or "" to serve.
func parseCommand(args []string) (string, error) {
	var cmd string
	if len(args) > 0 {
		cmd = args[0]
	}
	switch {
	case len(args) == 0,
		len(args) == 1 && (cmd == "sync-clients" || cmd == "check-schema"),
		len(args) == 2 && cmd == "disable-user":
		return cmd, nil
	default:
		return "", fmt.Errorf("unknown arguments %q; the commands are sync-clients, check-schema and disable-user <email>", args)
	}
}

// checkSchema is the deploy gate: it fails when any OP table or index is
// missing or behind the release.
func checkSchema(ctx context.Context, storage *oidcsql.Store) error {
	if err := storage.ValidateSchema(ctx); err != nil {
		return fmt.Errorf("schema check failed: %w", err)
	}
	log.Printf("schema ok")
	return nil
}

func run(args []string) error {
	cmd, err := parseCommand(args)
	if err != nil {
		return err
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := databasesql.Open(cfg.eng.driver, cfg.dsn)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	drained := true
	defer func() {
		if drained {
			_ = db.Close()
		}
	}()
	users := &userTable{db: db, eng: cfg.eng}
	storage, err := prepareStore(ctx, cfg, db, users)
	if err != nil {
		return err
	}
	switch cmd {
	case "sync-clients":
		return syncClients(ctx, storage)
	case "check-schema":
		return checkSchema(ctx, storage)
	}

	if err := ensureKeys(cfg.keysDir); err != nil {
		return err
	}
	build := func() ([]op.Option, error) { return buildOptions(cfg, storage, users) }
	opts, err := build()
	if err != nil {
		return err
	}
	handler, err := op.NewReloadable(opts...)
	if err != nil {
		return fmt.Errorf("op.NewReloadable: %w", err)
	}
	if cmd == "disable-user" {
		disableErr := users.disableUserByEmail(ctx, handler.Provider(), args[1])
		if disableErr == nil {
			log.Printf("user %s disabled and its grants revoked", args[1])
		}
		shutErr := within(shutdownTimeout, handler.Shutdown)
		drained = shutErr == nil
		return errors.Join(disableErr, shutErr)
	}
	var background sync.WaitGroup
	background.Go(func() { reloadOnHangup(ctx, handler, build) })
	background.Go(func() { sweepExpiredRows(ctx, storage) })

	// Reload, the sweep and the database belong to this process's lifecycle, so
	// it is spelled out here; the other examples share examples/internal/serve.
	srv := &http.Server{
		Addr:              cfg.addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	log.Printf("production-sql example listening on %s (issuer %s)", cfg.addr, cfg.issuer)

	var listenErr error
	select {
	case err := <-errCh:
		listenErr = fmt.Errorf("listen: %w", err)
	case <-ctx.Done():
	}
	stop() // ends the reload and the sweep; a second signal ends the process at once
	// Stop accepting first, then let the OP finish its logout deliveries and
	// the revocations it owes. The database closes only after both: on an error
	// a handler may still be using it.
	err = errors.Join(
		within(shutdownTimeout, srv.Shutdown),
		within(shutdownTimeout, handler.Shutdown),
	)
	background.Wait()
	drained = err == nil
	return errors.Join(listenErr, err)
}

// shutdownTimeout is the time op.Provider.Shutdown asks for. The supervisor's
// own limit (terminationGracePeriodSeconds, TimeoutStopSec) has to cover it
// twice, once for the server and once for the OP.
const shutdownTimeout = 90 * time.Second

// within calls shutdown with a deadline of its own.
func within(limit time.Duration, shutdown func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return shutdown(ctx)
}

// prepareStore wraps db in the SQL adapter; op.New checks the schema. The
// DSN is never logged: a MySQL or PostgreSQL DSN carries credentials.
func prepareStore(ctx context.Context, cfg config, db *databasesql.DB, users *userTable) (*oidcsql.Store, error) {
	storage, err := oidcsql.New(db, cfg.eng.oidc())
	if err != nil {
		return nil, fmt.Errorf("oidcsql.New: %w", err)
	}
	if !cfg.migrate {
		return storage, nil
	}
	if err := storage.Migrate(ctx); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if err := users.createDemoUsers(ctx); err != nil {
		return nil, fmt.Errorf("create demo users: %w", err)
	}
	log.Printf("schema and demo users ready")
	return storage, nil
}

// buildOptions is the complete option list. Start-up and every reload
// call it, so a reload re-reads the key directory and nothing else drifts.
// Behind a TLS-terminating ingress, add op.WithTrustedProxies with the
// ingress CIDRs so the OP sees the client address.
func buildOptions(cfg config, storage *oidcsql.Store, users *userTable) ([]op.Option, error) {
	keyset, cookieKeys, err := loadKeys(cfg.keysDir)
	if err != nil {
		return nil, err
	}
	return []op.Option{
		op.WithIssuer(cfg.issuer),
		// Without a logger the OP's request-time logs and audit events are
		// discarded; route them to your pipeline.
		op.WithLogger(slog.Default()),
		op.WithStore(storage),
		op.WithKeyset(keyset),
		op.WithCookieKeys(cookieKeys...),
		// The claims behind /userinfo and the ID token come from the same
		// users table the password is checked against.
		op.WithProfile(profile.OAuth21),
		op.WithLoginFlow(op.LoginFlow{Primary: op.PrimaryPassword{
			Store:         users,
			LegacySchemes: []op.PasswordHashScheme{op.BcryptHashScheme()},
		}}),
		op.WithStaticClients(staticClients()...),
	}, nil
}

// reloadOnHangup rebuilds the Provider on SIGHUP. A rejected reload
// leaves the running configuration serving.
func reloadOnHangup(ctx context.Context, handler *op.Reloadable, build func() ([]op.Option, error)) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
		}
		opts, err := build()
		if err == nil {
			// A signal does not cut short the drain of the outgoing Provider.
			err = within(time.Minute, func(ctx context.Context) error { return handler.Reload(ctx, opts...) })
		}
		if err != nil {
			log.Printf("reload rejected, the previous configuration keeps serving: %v", err)
			continue
		}
		log.Printf("reloaded keys and options")
	}
}

// sweepExpiredRows deletes expired OP rows at startup and once an hour.
// One replica running it is enough; concurrent sweeps on several replicas
// are safe (the DELETEs are idempotent) but redundant. It must never be
// reachable from an HTTP route.
func sweepExpiredRows(ctx context.Context, storage *oidcsql.Store) {
	err := storage.RunGC(ctx, time.Hour, func(stats oidcsql.GCStats, err error) {
		if err != nil {
			log.Printf("gc failed after deleting %d rows: %v", stats.Total(), err)
			return
		}
		log.Printf("gc deleted %d expired rows", stats.Total())
	})
	if err != nil {
		log.Printf("gc not scheduled: %v", err)
	}
}
