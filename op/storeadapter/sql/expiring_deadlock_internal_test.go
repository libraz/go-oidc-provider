package oidcsql

import (
	"context"
	databasesql "database/sql"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestExpiringRecords_RunADeadlockedWriteAgain: callers that take over the same
// expired row at once can deadlock. That says nothing about the key, so the
// victim tries again instead of failing the request.
func TestExpiringRecords_RunADeadlockedWriteAgain(t *testing.T) {
	t.Parallel()

	expires := time.Now().UTC().Add(time.Hour)
	for _, tc := range []struct {
		name string
		only int
		save func(context.Context, *Store) error
	}{
		{"device code", 1, func(ctx context.Context, s *Store) error {
			return s.DeviceCodes().Save(ctx, &store.DeviceCode{ID: "d", UserCode: "u", ClientID: "c", ExpiresAt: expires})
		}},
		{"CIBA request", 1, func(ctx context.Context, s *Store) error {
			return s.CIBARequests().Save(ctx, &store.CIBARequest{ID: "r", Subject: "s", ClientID: "c", ExpiresAt: expires})
		}},
		{"JTI, removing the expired one", 1, func(ctx context.Context, s *Store) error {
			return s.ConsumedJTIs().Mark(ctx, "j", expires)
		}},
		{"JTI, insert", 2, func(ctx context.Context, s *Store) error {
			return s.ConsumedJTIs().Mark(ctx, "j", expires)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := databasesql.OpenDB(&deadlockedConn{only: tc.only})
			t.Cleanup(func() { _ = db.Close() })
			s, err := New(db, SQLite())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if err := tc.save(t.Context(), s); err != nil {
				t.Errorf("a write the engine gave up once: %v, want it to succeed", err)
			}
		})
	}
}
