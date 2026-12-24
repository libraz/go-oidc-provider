//go:build testcontainers

package oidcsql_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestMySQL_KeyVariantIsNotFound looks up the keys a client or a browser sends
// back by another spelling. MySQL's default collation takes one in another case
// for the stored key, and utf8mb4_bin one with a trailing space.
func TestMySQL_KeyVariantIsNotFound(t *testing.T) {
	t.Parallel()
	onSupportedMySQL(t, testKeyVariantIsNotFound)
}

func testKeyVariantIsNotFound(t *testing.T, image string) { //nolint:thelper // a test body: a failure names its own line.
	const key = "Key-a"
	ctx := t.Context()
	s, err := oidcsql.New(newMySQLServerDBFactory(t, image, false)(t), oidcsql.MySQL(), oidcsql.WithClock(&fixedClock{now: contract.Reference}))
	if err != nil {
		t.Fatalf("oidcsql.New: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	now, later := contract.Reference, contract.Reference.Add(time.Hour)

	for what, err := range map[string]error{
		"grant": s.Grants().Save(ctx, &store.Grant{ID: key, Subject: "user", ClientID: "rp", CreatedAt: now, UpdatedAt: now}),
		"grant revocation": s.GrantRevocations().RevokeGrant(ctx, store.GrantTombstone{
			GrantID: key, RevokedAt: now, ExpiresAt: later,
		}),
		"session": s.Sessions().Save(ctx, &store.Session{
			ID: key, ChooserGroupID: key, Subject: "user", CreatedAt: now, UpdatedAt: now, ExpiresAt: later,
		}),
		"stream": s.SSFStreams().Create(ctx, &store.SSFStream{
			ID: key, ClientID: "rp", Status: store.SSFStreamEnabled,
			Delivery: store.SSFDelivery{Method: store.SSFDeliveryPoll}, CreatedAt: now, UpdatedAt: now,
		}),
	} {
		if err != nil {
			t.Fatalf("store the %s: %v", what, err)
		}
	}
	if err := s.SSFEvents().Enqueue(ctx, &store.SSFEvent{
		JTI: key, StreamID: key, Kind: store.SSFEventKindEvent, Delivery: store.SSFDeliveryPoll,
		Claims: []byte(`{}`), ExpiresAt: later,
	}); err != nil {
		t.Fatalf("store the event: %v", err)
	}

	// Each lookup reports whether id reached the row stored under key.
	found := func(err error) (bool, error) {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	pending := func(ctx context.Context, stream string) (bool, error) {
		events, _, err := s.SSFEvents().Pending(ctx, stream, 1)
		return len(events) > 0, err
	}
	for table, lookup := range map[string]func(ctx context.Context, id string) (bool, error){
		"grants": func(ctx context.Context, id string) (bool, error) {
			_, err := s.Grants().Find(ctx, id)
			return found(err)
		},
		"grant_revocations": func(ctx context.Context, id string) (bool, error) {
			return s.GrantRevocations().IsRevoked(ctx, id, "", now)
		},
		"sessions": func(ctx context.Context, id string) (bool, error) {
			_, err := s.Sessions().Find(ctx, id)
			return found(err)
		},
		"sessions, chooser group": func(ctx context.Context, id string) (bool, error) {
			rows, err := s.Sessions().ListByChooserGroup(ctx, id)
			return len(rows) > 0, err
		},
		"ssf_streams": func(ctx context.Context, id string) (bool, error) {
			_, err := s.SSFStreams().Get(ctx, id)
			return found(err)
		},
		"ssf_events, stream": pending,
	} {
		for id, want := range map[string]bool{key: true, "KEY-A": false, key + " ": false} {
			if got, err := lookup(ctx, id); err != nil || got != want {
				t.Errorf("%s: %q finds the row = %v, %v; want %v", table, id, got, err, want)
			}
		}
	}

	for _, jti := range []string{"KEY-A", key + " ", key} {
		if err := s.SSFEvents().Ack(ctx, key, []string{jti}); err != nil {
			t.Fatalf("Ack(%q): %v", jti, err)
		}
		if got, err := pending(ctx, key); err != nil || got != (jti != key) {
			t.Errorf("after Ack(%q) the event is pending = %v, %v; want %v", jti, got, err, jti != key)
		}
	}
}
