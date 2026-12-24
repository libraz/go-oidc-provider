//go:build testcontainers

package oidcsql_test

import (
	"bytes"
	"cmp"
	"context"
	databasesql "database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/testcontainers/testcontainers-go"
	mysqlmod "github.com/testcontainers/testcontainers-go/modules/mysql"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/libraz/go-oidc-provider/internal/testutil/container"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// mysqlImage is the server every MySQL test boots. The default is the current
// LTS release; bumping it must coincide with re-running the full contract
// suite, and must stay aligned with the example compose files
// (examples/07-mysql-store, examples/09-redis-volatile).
// CONTRACT_MYSQL_IMAGE replaces it.
var mysqlImage = cmp.Or(os.Getenv("CONTRACT_MYSQL_IMAGE"), "mysql:8.4")

// onSupportedMySQL runs test against the oldest server the adapter accepts and
// against [mysqlImage]. The schema tests use it; the store contract runs on
// [mysqlImage] only.
func onSupportedMySQL(t *testing.T, test func(t *testing.T, image string)) {
	t.Helper()
	for _, image := range slices.Compact([]string{"mysql:" + oidcsql.MinMySQLVersion, mysqlImage}) {
		t.Run(image, func(t *testing.T) {
			t.Parallel()
			test(t, image)
		})
	}
}

// newMySQLFactory boots a single MySQL container for the calling test,
// opens a root admin connection, and returns a [contract.Factory] that
// creates a fresh database per sub-test. The container terminates via
// [testing.T.Cleanup] after the parent test (and all parallel
// sub-tests) finishes. If Docker is not reachable the parent test is
// skipped rather than failed — opt-in tests must not break a default
// `go test` run. RELEASE_CONTRACT_REQUIRED=1 upgrades that absence to
// a failure for release gates.
func newMySQLFactory(t *testing.T) contract.Factory {
	return newMySQLFactoryWithClientFoundRows(t, false)
}

// newMySQLFactoryWithClientFoundRows is kept separate from the normal
// contract factory so the affected-row compatibility mode is exercised by an
// explicit regression without changing the default container configuration.
func newMySQLFactoryWithClientFoundRows(t *testing.T, clientFoundRows bool) contract.Factory {
	t.Helper()
	openDB := newMySQLDBFactory(t, clientFoundRows)
	return func(t *testing.T) contract.Backend {
		t.Helper()
		// One clock per sub-test: the harness advances it to reach the
		// expired-after-the-fact states, and sub-tests run in parallel
		// against the same server, so a shared clock would let one
		// sub-test expire another's live records.
		clock := &fixedClock{now: contract.Reference}
		db := openDB(t)
		s, err := oidcsql.New(db, oidcsql.MySQL(), oidcsql.WithClock(clock))
		if err != nil {
			t.Fatalf("oidcsql.New: %v", err)
		}
		if err := s.Migrate(t.Context()); err != nil {
			t.Fatalf("Migrate: %v", err)
		}
		return contract.Backend{
			Store: s,
			Users: s.Users(),
			Now:   clock.Now,
			Advance: func(delta time.Duration) {
				clock.now = clock.now.Add(delta)
			},
			SeedUser: seedContractUser(s),
		}
	}
}

// newMySQLDBFactory boots the container and returns a function that
// opens a connection to a fresh, empty database per call. Each opt adjusts
// the per-database driver config before it is opened.
func newMySQLDBFactory(t *testing.T, clientFoundRows bool, opts ...func(*mysqldriver.Config)) func(*testing.T) *databasesql.DB {
	t.Helper()
	return newMySQLServerDBFactory(t, mysqlImage, clientFoundRows, opts...)
}

// newMySQLServerDBFactory is newMySQLDBFactory for another server image.
func newMySQLServerDBFactory(t *testing.T, image string, clientFoundRows bool, opts ...func(*mysqldriver.Config)) func(*testing.T) *databasesql.DB {
	t.Helper()
	ctx := context.Background()

	ctr, err := mysqlmod.Run(ctx, image,
		mysqlmod.WithUsername("root"),
		mysqlmod.WithPassword("oidcpw"),
		mysqlmod.WithDatabase("oidc_admin"),
		// Servers side by side can use up the host's fs.aio-max-nr, and the next one exits.
		testcontainers.WithCmdArgs("--innodb-use-native-aio=OFF"),
		// Each sub-test creates and migrates a database, and most of that time is disk flushing.
		testcontainers.WithTmpfs(map[string]string{"/var/lib/mysql": "rw"}),
		testcontainers.WithWaitStrategy(wait.ForLog("port: 3306  ")),
	)
	container.Require(t, "mysql", err)
	t.Cleanup(func() {
		_ = ctr.Terminate(context.Background())
	})

	adminDSN, err := ctr.ConnectionString(ctx, "parseTime=true", "multiStatements=true")
	if err != nil {
		t.Fatalf("ConnectionString: %v", err)
	}
	baseCfg, err := mysqldriver.ParseDSN(adminDSN)
	if err != nil {
		t.Fatalf("ParseDSN: %v", err)
	}

	admin, err := databasesql.Open("mysql", adminDSN)
	if err != nil {
		t.Fatalf("open admin: %v", err)
	}
	admin.SetMaxOpenConns(4)
	t.Cleanup(func() { _ = admin.Close() })

	var seq atomic.Uint64

	return func(t *testing.T) *databasesql.DB {
		t.Helper()
		// Database name is built from a process-local counter so it
		// satisfies MySQL's regular identifier grammar without quoting
		// (purely [a-z_0-9]).
		dbName := fmt.Sprintf("oidc_t_%d", seq.Add(1))
		if _, err := admin.ExecContext(t.Context(), "CREATE DATABASE `"+dbName+"`"); err != nil {
			t.Fatalf("CREATE DATABASE %s: %v", dbName, err)
		}

		sub := *baseCfg
		sub.DBName = dbName
		sub.ClientFoundRows = clientFoundRows
		for _, opt := range opts {
			opt(&sub)
		}
		db, err := databasesql.Open("mysql", sub.FormatDSN())
		if err != nil {
			t.Fatalf("open %s: %v", dbName, err)
		}
		t.Cleanup(func() {
			_ = db.Close()
			_, _ = admin.ExecContext(context.Background(), "DROP DATABASE `"+dbName+"`")
		})
		return db
	}
}

// TestMySQL_Contract runs the full store contract harness against a
// MySQL instance booted via testcontainers-go. The test is gated
// by the `testcontainers` build tag so a default `go test` invocation
// stays driver- and Docker-free; CI opts in via
// `go test -tags=testcontainers ./...` when Docker is available.
func TestMySQL_Contract(t *testing.T) {
	t.Parallel()
	factory := newMySQLFactory(t)
	runFullContract(t, factory)
}

// TestMySQL_ClientFoundRows_FullContract runs the complete store contract
// suite — every substore's conditional UPDATE/INSERT case, including the
// single-use Consume paths (authorization code, PAR, refresh), TOTP
// Accept/CompareAndSwap, session Touch, interaction CompareAndSwap,
// device-code and CIBA poll recording, and IAT IncrementUses — with
// CLIENT_FOUND_ROWS enabled. Several managed-MySQL proxies force this
// compatibility mode on regardless of what the driver DSN requests, so the
// adapter's affected-row handling (a matched-but-unchanged row counts as
// zero rows without the flag, but as one row with it) must reach the same
// observable outcome either way, not merely avoid a driver-level error.
//
// Tracks: CVE-2026-90997 (MySQL/MariaDB CLIENT_FOUND_ROWS compatibility
// mode) — a store adapter that infers single-use consumption from a raw
// RowsAffected count is fooled under this mode, since a matched row
// that the UPDATE left unchanged (the code/token was already consumed)
// reports as affected instead of as zero, defeating the single-use
// guard. Structural property: consumption is judged from the row's own
// state after the statement, not from the driver's affected-row count.
func TestMySQL_ClientFoundRows_FullContract(t *testing.T) {
	t.Parallel()
	factory := newMySQLFactoryWithClientFoundRows(t, true)
	runFullContract(t, factory)
}

// TestMySQL_ClientFoundRowsMFAPut exercises the driver mode used by services
// that want UPDATE matched-row counts. Put must not infer a row-version
// overflow from RowsAffected: it installs a fresh opaque token in the INSERT
// row itself, so repeating an otherwise identical record remains a successful
// replacement even when clientFoundRows=true.
func TestMySQL_ClientFoundRowsMFAPut(t *testing.T) {
	t.Parallel()
	factory := newMySQLFactoryWithClientFoundRows(t, true)
	b := factory(t)
	s, ok := b.Store.(*oidcsql.Store)
	if !ok {
		t.Fatalf("factory produced %T, want *oidcsql.Store", b.Store)
	}
	ctx := context.Background()

	totp := &store.TOTPRecord{
		Subject:          "client-found-rows-totp",
		SecretCiphertext: []byte{0x01, 0x02},
		ConfirmedAt:      contract.Reference,
	}
	if err := s.TOTPs().Put(ctx, totp); err != nil {
		t.Fatalf("first TOTP Put: %v", err)
	}
	totpFirst, err := s.TOTPs().Get(ctx, totp.Subject)
	if err != nil {
		t.Fatalf("first TOTP Get: %v", err)
	}
	if err := s.TOTPs().Put(ctx, totpFirst); err != nil {
		t.Fatalf("same-value TOTP Put with clientFoundRows=true: %v", err)
	}
	totpSecond, err := s.TOTPs().Get(ctx, totp.Subject)
	if err != nil {
		t.Fatalf("second TOTP Get: %v", err)
	}
	if totpSecond.Version == 0 || totpSecond.Version == totpFirst.Version {
		t.Fatalf("TOTP repeated Put Version = %d, want a fresh token after %d", totpSecond.Version, totpFirst.Version)
	}

	email := &store.EmailOTPRecord{
		Subject:     "client-found-rows-email",
		CodeSalt:    []byte{0x03},
		CodeHash:    []byte{0x04},
		SentAt:      contract.Reference,
		ExpiresAt:   contract.Reference.Add(time.Hour),
		RetainUntil: contract.Reference.Add(24 * time.Hour),
	}
	if err := s.EmailOTPs().Put(ctx, email); err != nil {
		t.Fatalf("first email OTP Put: %v", err)
	}
	emailFirst, err := s.EmailOTPs().Get(ctx, email.Subject)
	if err != nil {
		t.Fatalf("first email OTP Get: %v", err)
	}
	if err := s.EmailOTPs().Put(ctx, emailFirst); err != nil {
		t.Fatalf("same-value email OTP Put with clientFoundRows=true: %v", err)
	}
	emailSecond, err := s.EmailOTPs().Get(ctx, email.Subject)
	if err != nil {
		t.Fatalf("second email OTP Get: %v", err)
	}
	if emailSecond.Version == 0 || emailSecond.Version == emailFirst.Version {
		t.Fatalf("email OTP repeated Put Version = %d, want a fresh token after %d", emailSecond.Version, emailFirst.Version)
	}
}

// TestMySQL_ClientFoundRowsConditionalInserts covers the two writes whose
// whole purpose is to lose against a row that already exists: the create arm
// of the lockout compare-and-swap, and the nil-previous email-OTP
// reservation. Both are conditional inserts, and under clientFoundRows=true
// an insert that matched an existing row and changed nothing reports the same
// affected-row count as one that stored the caller's values.
//
// Reporting the loser as a winner is not a cosmetic error in either case. The
// reservation is the ceiling on how many messages a subject can be sent, so a
// send that believes it reserved delivers a code that the verify step will
// never accept — the stored challenge is somebody else's — and it can repeat
// for as long as the attacker keeps asking. The counter is the cross-factor
// brute-force gate, so two concurrent failures reported as two fresh creates
// leave the count at one.
func TestMySQL_ClientFoundRowsConditionalInserts(t *testing.T) {
	t.Parallel()
	b := newMySQLFactoryWithClientFoundRows(t, true)(t)
	s, ok := b.Store.(*oidcsql.Store)
	if !ok {
		t.Fatalf("factory produced %T, want *oidcsql.Store", b.Store)
	}
	ctx := context.Background()

	lockouts := s.AuthnLockouts()
	const lockoutSubject = "client-found-rows-lockout"
	created, err := lockouts.CompareAndSwap(ctx, 0, &store.AuthnLockoutRecord{
		Subject:        lockoutSubject,
		FailedCount:    1,
		FirstFailureAt: contract.Reference,
	})
	if err != nil || !created {
		t.Fatalf("first failure created=%v err=%v, want the counter to be created", created, err)
	}
	// A second first-failure: same expectation of an empty key, different
	// values. It has to be told it lost so the caller re-reads and advances
	// the counter the winner installed.
	created, err = lockouts.CompareAndSwap(ctx, 0, &store.AuthnLockoutRecord{
		Subject:        lockoutSubject,
		FailedCount:    1,
		FirstFailureAt: contract.Reference.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("second create-arm compare-and-swap: %v", err)
	}
	if created {
		t.Fatal("the second create-arm compare-and-swap reported success against an existing counter; " +
			"two concurrent failures would leave the brute-force count at one")
	}
	stored, err := lockouts.Get(ctx, lockoutSubject)
	if err != nil {
		t.Fatalf("Get the lockout counter: %v", err)
	}
	if !stored.FirstFailureAt.Equal(contract.Reference) {
		t.Errorf("stored FirstFailureAt = %v, want the winner's %v: the losing create overwrote the window anchor",
			stored.FirstFailureAt, contract.Reference)
	}

	otps := s.EmailOTPs()
	const otpSubject = "client-found-rows-otp-reservation"
	reserved := &store.EmailOTPRecord{
		Subject:           otpSubject,
		CodeSalt:          []byte{0x01},
		CodeHash:          []byte{0x01},
		SentAt:            contract.Reference,
		ExpiresAt:         contract.Reference.Add(5 * time.Minute),
		RetainUntil:       contract.Reference.Add(24 * time.Hour),
		SendCount:         1,
		SendWindowStart:   contract.Reference,
		LastSendAttemptAt: contract.Reference,
	}
	if err := otps.CompareAndSwap(ctx, nil, reserved); err != nil {
		t.Fatalf("first send reservation: %v", err)
	}
	second := *reserved
	second.CodeSalt = []byte{0x02}
	second.CodeHash = []byte{0x02}
	if err := otps.CompareAndSwap(ctx, nil, &second); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("second send reservation err=%v, want ErrAlreadyConsumed: a send that believes it reserved delivers a code", err)
	}
	held, err := otps.Get(ctx, otpSubject)
	if err != nil {
		t.Fatalf("Get the reserved challenge: %v", err)
	}
	if !bytes.Equal(held.CodeHash, reserved.CodeHash) {
		t.Errorf("stored CodeHash = %v, want the winner's %v: the losing send replaced the challenge it was refused",
			held.CodeHash, reserved.CodeHash)
	}
	if held.SendCount != 1 {
		t.Errorf("stored SendCount = %d, want 1: the losing send left its bookkeeping behind", held.SendCount)
	}
}
