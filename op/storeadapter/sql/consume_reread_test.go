package oidcsql_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

const loseWriteTrigger = "CREATE TRIGGER lose_write BEFORE UPDATE ON {table} " +
	"BEGIN UPDATE {table} SET amr = 'unreadable'; SELECT RAISE(IGNORE); END"

// TestSQLite_ConsumeReportsAFailedReread pins that a Consume which loses
// its write and then cannot read the record says so: "already consumed"
// arms the replay cascade, and "conflict" tells the client its code is
// still pending. A trigger drops the write and leaves an unreadable row.
func TestSQLite_ConsumeReportsAFailedReread(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	live := now.Add(time.Hour)
	cases := []struct {
		name, table string
		consume     func(context.Context, *oidcsql.Store) error
	}{
		{"authorization code", "oidc_authorization_codes", func(ctx context.Context, s *oidcsql.Store) error {
			if err := s.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{
				ID: "id", ClientID: "c", GrantID: "g", Subject: "sub", ExpiresAt: live, CreatedAt: now,
			}); err != nil {
				return fmt.Errorf("save: %w", err)
			}
			_, err := s.AuthorizationCodes().Consume(ctx, "id")
			return err
		}},
		{"device code", "oidc_device_codes", func(ctx context.Context, s *oidcsql.Store) error {
			if err := s.DeviceCodes().Save(ctx, &store.DeviceCode{
				ID: "id", UserCode: "ABCD-EFGH", ClientID: "c", Subject: "sub",
				Status: store.DeviceCodeStatusApproved, ExpiresAt: live, IssuedAt: now,
			}); err != nil {
				return fmt.Errorf("save: %w", err)
			}
			_, err := s.DeviceCodes().Consume(ctx, "id")
			return err
		}},
		{"ciba request", "oidc_ciba_requests", func(ctx context.Context, s *oidcsql.Store) error {
			if err := s.CIBARequests().Save(ctx, &store.CIBARequest{
				ID: "id", ClientID: "c", Subject: "sub",
				Status: store.CIBARequestStatusApproved, ExpiresAt: live, IssuedAt: now,
			}); err != nil {
				return fmt.Errorf("save: %w", err)
			}
			_, err := s.CIBARequests().Consume(ctx, "id")
			return err
		}},
	}
	for _, tc := range cases {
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
			if _, err := db.ExecContext(t.Context(), strings.ReplaceAll(loseWriteTrigger, "{table}", tc.table)); err != nil {
				t.Fatalf("create trigger: %v", err)
			}
			err = tc.consume(t.Context(), s)
			for _, outcome := range []error{nil, store.ErrAlreadyConsumed, store.ErrConflict, store.ErrNotFound} {
				if errors.Is(err, outcome) {
					t.Fatalf("Consume = %v, want the fault of the read", err)
				}
			}
			t.Logf("Consume: %v", err)
		})
	}
}
