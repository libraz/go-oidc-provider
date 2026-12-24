package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

func openSweepStore(t *testing.T) (*oidcsql.Store, *databasesql.DB, time.Time) {
	t.Helper()
	ctx := context.Background()
	db := openSQLite(t)
	clock := &fixedClock{now: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)}
	s, err := oidcsql.New(db, oidcsql.SQLite(), oidcsql.WithClock(clock))
	if err != nil {
		t.Fatalf("oidcsql.New: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return s, db, clock.Now()
}

func countRows(t *testing.T, db *databasesql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// A Save deletes no expired row but the one that holds its key; the others
// wait for GC.
func TestSQLite_ExpiringSave_LeavesExpiredRowsToGC(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s, db, now := openSweepStore(t)
	for i := range 2 {
		id, expires := fmt.Sprintf("row-%d", i), now.Add(time.Duration(2*i-1)*time.Hour)
		if err := s.DeviceCodes().Save(ctx, &store.DeviceCode{
			ID: id, ClientID: "client-1", UserCode: id, Interval: 5 * time.Second, IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: expires,
		}); err != nil {
			t.Fatalf("Save device code: %v", err)
		}
		if err := s.CIBARequests().Save(ctx, &store.CIBARequest{
			ID: id, ClientID: "client-1", Subject: "user-1", Interval: 5 * time.Second, IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: expires,
		}); err != nil {
			t.Fatalf("Save CIBA request: %v", err)
		}
	}
	for _, table := range []string{"oidc_device_codes", "oidc_ciba_requests"} {
		if got := countRows(t, db, table); got != 2 {
			t.Errorf("%s holds %d rows after a Save, want the expired one still there", table, got)
		}
	}
	for name, sub := range map[string]any{"DeviceCodes": s.DeviceCodes(), "CIBARequests": s.CIBARequests()} {
		sweeper, ok := sub.(interface {
			GC(ctx context.Context, cutoff time.Time) (int, error)
		})
		if !ok {
			t.Fatalf("%s() has no GC method", name)
		}
		if n, err := sweeper.GC(ctx, now); n != 1 || err != nil {
			t.Errorf("%s().GC = %d, %v; want the expired row", name, n, err)
		}
	}
}

// When the expired holder of a key cannot be deleted, nobody knows whether the
// key is taken, so Save reports the store's failure.
func TestSQLite_ExpiringSave_ReportsAFailedReclaim(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s, db, now := openSweepStore(t)
	device := func(expires time.Time) error {
		return s.DeviceCodes().Save(ctx, &store.DeviceCode{
			ID: "same", ClientID: "client-1", UserCode: "SAME", Interval: 5 * time.Second, IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: expires,
		})
	}
	ciba := func(expires time.Time) error {
		return s.CIBARequests().Save(ctx, &store.CIBARequest{
			ID: "same", ClientID: "client-1", Subject: "user-1", Interval: 5 * time.Second, IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: expires,
		})
	}
	for table, save := range map[string]func(time.Time) error{"oidc_device_codes": device, "oidc_ciba_requests": ciba} {
		if err := save(now.Add(-time.Hour)); err != nil {
			t.Fatalf("%s: Save expired: %v", table, err)
		}
		if _, err := db.ExecContext(ctx, "CREATE TRIGGER keep_"+table+" BEFORE DELETE ON "+table+
			" BEGIN SELECT RAISE(ABORT, 'delete refused'); END"); err != nil {
			t.Fatalf("create trigger: %v", err)
		}
		if err := save(now.Add(time.Hour)); err == nil || errors.Is(err, store.ErrAlreadyExists) {
			t.Errorf("%s: Save over a row that cannot be deleted = %v, want the store's failure", table, err)
		}
	}
}

// A Save whose user_code is held by an expired row reclaims the slot
// immediately; a live holder still reports ErrAlreadyExists.
func TestSQLite_DeviceCodeSave_ReclaimsExpiredUserCode(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s, _, now := openSweepStore(t)
	dc := s.DeviceCodes()

	save := func(id, userCode string, expires time.Time) error {
		return dc.Save(ctx, &store.DeviceCode{
			ID: id, ClientID: "client-1", UserCode: userCode,
			Interval: 5 * time.Second, IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: expires,
		})
	}
	// A record that expires now reads as absent already.
	if err := save("dead", "SHARED-1", now); err != nil {
		t.Fatalf("Save expired: %v", err)
	}
	if err := save("alive", "SHARED-1", now.Add(time.Hour)); err != nil {
		t.Fatalf("Save over expired user_code: %v", err)
	}
	got, err := dc.FindByUserCode(ctx, "SHARED-1")
	if err != nil {
		t.Fatalf("FindByUserCode: %v", err)
	}
	if !got.ExpiresAt.After(now) {
		t.Fatalf("FindByUserCode returned the expired holder: %+v", got)
	}
	if err := save("other", "SHARED-1", now.Add(time.Hour)); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("Save over live user_code = %v, want ErrAlreadyExists", err)
	}
}

// A Save reusing the identifier of an expired CIBA row replaces it.
func TestSQLite_CIBARequestSave_ReclaimsExpiredID(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s, _, now := openSweepStore(t)
	cr := s.CIBARequests()

	save := func(id string, expires time.Time) error {
		return cr.Save(ctx, &store.CIBARequest{
			ID: id, ClientID: "client-1", Subject: "user-1",
			Interval: 5 * time.Second, IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: expires,
		})
	}
	// A record that expires now reads as absent already.
	if err := save("same", now); err != nil {
		t.Fatalf("Save expired: %v", err)
	}
	if err := save("same", now.Add(time.Hour)); err != nil {
		t.Fatalf("Save over expired id: %v", err)
	}
	if _, err := cr.FindByAuthReqID(ctx, "same"); err != nil {
		t.Fatalf("FindByAuthReqID after reclaim: %v", err)
	}
	if err := save("same", now.Add(time.Hour)); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("Save over live id = %v, want ErrAlreadyExists", err)
	}
}
