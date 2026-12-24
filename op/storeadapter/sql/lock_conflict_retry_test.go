package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"modernc.org/sqlite"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// firstWrites holds the case names whose first write has been aborted. It
// lives outside the database because the abort rolls the database back.
var firstWrites sync.Map

// errFirstWrite is the result of registering first_write. Opening a connection
// reads the driver's function map without its lock, so this happens before any
// test runs.
var errFirstWrite = sqlite.RegisterScalarFunction("first_write", 1,
	func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		if _, seen := firstWrites.LoadOrStore(args[0], true); seen {
			return int64(0), nil
		}
		return int64(1), nil
	})

// abortFirstWriteTrigger refuses the first {event} on {table} with the
// message of SQLite for an outdated snapshot, which comes without a wait.
const abortFirstWriteTrigger = "CREATE TRIGGER abort_first BEFORE {event} ON {table} " +
	"WHEN first_write('{case}') = 1 BEGIN SELECT RAISE(ROLLBACK, 'database is locked (517)'); END"

// TestSQLite_InternalTransactionsRerunAfterALockConflict pins that an
// operation spanning several statements survives being the engine's victim:
// its caller never sees the abort and the whole operation takes effect.
func TestSQLite_InternalTransactionsRerunAfterALockConflict(t *testing.T) {
	t.Parallel()
	if errFirstWrite != nil {
		t.Fatalf("register first_write: %v", errFirstWrite)
	}
	now := time.Now().UTC().Truncate(time.Second)
	stream := &store.SSFStream{
		ID: "stream", ClientID: "client", Status: store.SSFStreamEnabled,
		Delivery:  store.SSFDelivery{Method: store.SSFDeliveryPoll},
		CreatedAt: now, UpdatedAt: now,
	}
	event := func(jti string) *store.SSFEvent {
		return &store.SSFEvent{
			JTI: jti, StreamID: stream.ID, Kind: store.SSFEventKindEvent, Delivery: store.SSFDeliveryPoll,
			Claims: []byte(`{}`), NextAttemptAt: now, ExpiresAt: now.Add(time.Hour),
		}
	}
	passkey := &store.PasskeyRecord{CredentialID: []byte("cred"), Subject: "sub", SignCount: 1, CreatedAt: now}
	batch := func(hash string) *store.RecoveryBatch {
		return &store.RecoveryBatch{Subject: "sub", GeneratedAt: now, Codes: []store.RecoveryCode{{Hash: hash}}}
	}
	seedStream := func(ctx context.Context, s *oidcsql.Store) error {
		if err := s.SSFStreams().Create(ctx, stream); err != nil {
			return err
		}
		return s.SSFEvents().Enqueue(ctx, event("seeded"))
	}
	deviceCode := func(lifetime time.Duration) *store.DeviceCode {
		return &store.DeviceCode{ID: "same", UserCode: "SAME", ClientID: "client", IssuedAt: now, ExpiresAt: now.Add(lifetime)}
	}
	cibaRequest := func(lifetime time.Duration) *store.CIBARequest {
		return &store.CIBARequest{ID: "same", ClientID: "client", Subject: "sub", IssuedAt: now, ExpiresAt: now.Add(lifetime)}
	}
	for _, tc := range []struct {
		name, event, table string
		seed, run          func(context.Context, *oidcsql.Store) error
		// check is a count query that must report 1 afterwards.
		check string
	}{
		{
			"stream update", "UPDATE", "oidc_ssf_events", seedStream,
			func(ctx context.Context, s *oidcsql.Store) error {
				paused := *stream
				paused.Status = store.SSFStreamPaused
				return s.SSFStreams().Update(ctx, &paused, nil)
			},
			"SELECT COUNT(*) FROM oidc_ssf_streams s JOIN oidc_ssf_events e ON e.stream_id = s.id WHERE s.status = 'paused' AND e.held = 1",
		},
		{
			"stream delete", "DELETE", "oidc_ssf_events", seedStream,
			func(ctx context.Context, s *oidcsql.Store) error { return s.SSFStreams().Delete(ctx, stream.ID) },
			"SELECT (SELECT COUNT(*) FROM oidc_ssf_streams) + (SELECT COUNT(*) FROM oidc_ssf_events) = 0",
		},
		{
			"event enqueue", "INSERT", "oidc_ssf_events",
			func(ctx context.Context, s *oidcsql.Store) error { return s.SSFStreams().Create(ctx, stream) },
			func(ctx context.Context, s *oidcsql.Store) error { return s.SSFEvents().Enqueue(ctx, event("queued")) },
			"SELECT COUNT(*) FROM oidc_ssf_events WHERE jti = 'queued'",
		},
		{
			"passkey assertion", "UPDATE", "oidc_passkeys",
			func(ctx context.Context, s *oidcsql.Store) error { return s.Passkeys().Put(ctx, passkey) },
			func(ctx context.Context, s *oidcsql.Store) error {
				_, err := s.Passkeys().UpdateAssertion(ctx, passkey.CredentialID,
					store.PasskeyAssertionUpdate{ExpectedSignCount: 1, SignCount: 2})
				return err
			},
			"SELECT COUNT(*) FROM oidc_passkeys WHERE sign_count = 2 AND clone_warning = 0",
		},
		{
			"recovery regeneration", "INSERT", "oidc_recovery_codes",
			func(ctx context.Context, s *oidcsql.Store) error { return s.RecoveryCodes().Put(ctx, batch("old")) },
			func(ctx context.Context, s *oidcsql.Store) error { return s.RecoveryCodes().Put(ctx, batch("new")) },
			"SELECT COUNT(*) = 1 AND MIN(code_hash) = 'new' FROM oidc_recovery_codes",
		},
		{
			"static client reconcile", "INSERT", "oidc_clients",
			func(context.Context, *oidcsql.Store) error { return nil },
			func(ctx context.Context, s *oidcsql.Store) error {
				return s.ReconcileStaticClients(ctx, []*store.Client{{ID: "static", Source: store.ClientSourceStatic}})
			},
			"SELECT COUNT(*) FROM oidc_clients WHERE id = 'static'",
		},
		{
			"device code over an expired one", "DELETE", "oidc_device_codes",
			func(ctx context.Context, s *oidcsql.Store) error {
				return s.DeviceCodes().Save(ctx, deviceCode(-time.Hour))
			},
			func(ctx context.Context, s *oidcsql.Store) error {
				return s.DeviceCodes().Save(ctx, deviceCode(time.Hour))
			},
			fmt.Sprintf("SELECT COUNT(*) FROM oidc_device_codes WHERE expires_at > %d", now.UnixNano()),
		},
		{
			"CIBA request over an expired one", "DELETE", "oidc_ciba_requests",
			func(ctx context.Context, s *oidcsql.Store) error {
				return s.CIBARequests().Save(ctx, cibaRequest(-time.Hour))
			},
			func(ctx context.Context, s *oidcsql.Store) error {
				return s.CIBARequests().Save(ctx, cibaRequest(time.Hour))
			},
			fmt.Sprintf("SELECT COUNT(*) FROM oidc_ciba_requests WHERE expires_at > %d", now.UnixNano()),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := openSQLite(t)
			s, err := oidcsql.New(db, oidcsql.SQLite())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if err := s.Migrate(t.Context()); err != nil {
				t.Fatalf("Migrate: %v", err)
			}
			if err := tc.seed(t.Context(), s); err != nil {
				t.Fatalf("seed: %v", err)
			}
			abortFirstWrite(t, db, tc.event, tc.table)
			if err := tc.run(t.Context(), s); err != nil {
				t.Errorf("operation whose first transaction was aborted: %v", err)
			}
			if _, aborted := firstWrites.Load(t.Name()); !aborted {
				t.Fatal("no write was aborted, so the case proves nothing")
			}
			var landed int
			if err := db.QueryRowContext(t.Context(), tc.check).Scan(&landed); err != nil {
				t.Fatalf("check: %v", err)
			}
			if landed != 1 {
				t.Errorf("%s = %d, want 1", tc.check, landed)
			}
		})
	}
}

func abortFirstWrite(t *testing.T, db *databasesql.DB, event, table string) {
	t.Helper()
	trigger := strings.NewReplacer("{event}", event, "{table}", table, "{case}", t.Name()).Replace(abortFirstWriteTrigger)
	if _, err := db.ExecContext(t.Context(), trigger); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
}
