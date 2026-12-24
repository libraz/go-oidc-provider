//go:build testcontainers

package oidcsql_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestMySQL_PaddedKeyIsAnotherKey looks records up by a value that differs from
// the stored one in trailing spaces, which the collation of client IDs, subjects
// and user codes ignores.
func TestMySQL_PaddedKeyIsAnotherKey(t *testing.T) {
	t.Parallel()
	onSupportedMySQL(t, testPaddedKeyIsAnotherKey)
}

func testPaddedKeyIsAnotherKey(t *testing.T, image string) { //nolint:thelper // a test body: a failure names its own line.
	ctx := t.Context()
	now := contract.Reference
	db := newMySQLServerDBFactory(t, image, false)(t)
	s, err := oidcsql.New(db, oidcsql.MySQL(), oidcsql.WithClock(&fixedClock{now: now}))
	if err != nil {
		t.Fatalf("oidcsql.New: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	grant := func(id, subject string, updated time.Time) *store.Grant {
		return &store.Grant{ID: id, Subject: subject, ClientID: "rp", CreatedAt: now, UpdatedAt: updated}
	}
	codes := s.DeviceCodes()
	for what, err := range map[string]error{
		"client":              s.RegisterClient(ctx, &store.Client{ID: "rp", Source: store.ClientSourceStatic}),
		"grant":               s.Grants().Save(ctx, grant("g-1", "認証", now)),
		"newer padded grant":  s.Grants().Save(ctx, grant("g-2", "認証 ", now.Add(time.Minute))),
		"grant of the padded": s.Grants().Save(ctx, grant("g-3", "padded ", now)),
		"stream": s.SSFStreams().Create(ctx, &store.SSFStream{
			ID: "stream", ClientID: "rp", Status: store.SSFStreamEnabled,
			Delivery: store.SSFDelivery{Method: store.SSFDeliveryPoll}, CreatedAt: now, UpdatedAt: now,
		}),
		"device code": codes.Save(ctx, &store.DeviceCode{
			ID: "device-code", ClientID: "rp", UserCode: "BCDFGHJK", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
		}),
	} {
		if err != nil {
			t.Fatalf("store the %s: %v", what, err)
		}
	}

	tx, err := s.BeginTx(ctx)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	for where, grants := range map[string]store.GrantStore{"store": s.Grants(), "transaction": tx.Grants()} {
		for _, want := range []*store.Grant{grant("g-1", "認証", now), grant("g-2", "認証 ", now), grant("g-3", "padded ", now)} {
			if got, err := grants.FindBySubjectClient(ctx, want.Subject, "rp"); err != nil || got.ID != want.ID {
				t.Errorf("%s: grant of %q = %+v, %v; want %s", where, want.Subject, got, err, want.ID)
			}
		}
		for _, key := range [][2]string{{"padded", "rp"}, {"認証", "rp "}, {"認証  ", "rp"}} {
			if got, err := grants.FindBySubjectClient(ctx, key[0], key[1]); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s: grant of %q = %+v, %v; want ErrNotFound", where, key, got, err)
			}
		}
	}

	const padded = "BCDFGHJK "
	for call, lookup := range map[string]func() error{
		"GetClient":                         func() error { _, err := s.GetClient(ctx, "rp "); return err },
		"GetByClient":                       func() error { _, err := s.SSFStreams().GetByClient(ctx, "rp "); return err },
		"FindByUserCode":                    func() error { _, err := codes.FindByUserCode(ctx, padded); return err },
		"ApproveByUserCode":                 func() error { return codes.ApproveByUserCode(ctx, padded, "user", now) },
		"DenyByUserCode":                    func() error { return codes.DenyByUserCode(ctx, padded, "denied") },
		"IncrementUserCodeStrikeByUserCode": func() error { _, err := codes.IncrementUserCodeStrikeByUserCode(ctx, padded); return err },
	} {
		if err := lookup(); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s with a trailing space = %v, want ErrNotFound", call, err)
		}
	}
	if rec, err := codes.FindByUserCode(ctx, "BCDFGHJK"); err != nil || rec.Status != store.DeviceCodeStatusPending || rec.UserCodeStrikes != 0 {
		t.Errorf("the device code = %+v, %v; want it pending without a strike", rec, err)
	}

	// The length is compared on the rows the index finds.
	var plan string
	if err := db.QueryRowContext(ctx, "EXPLAIN FORMAT=JSON "+s.GrantBySubjectClientQuery(), "認証", "認証", "rp", "rp").Scan(&plan); err != nil {
		t.Fatalf("EXPLAIN: %v", err)
	}
	if !strings.Contains(plan, `"access_type": "ref"`) || !strings.Contains(plan, `"key": "idx_oidc_grants_`) {
		t.Errorf("the grant lookup does not use an index:\n%s", plan)
	}
}
