//go:build testcontainers

package oidcsql_test

import (
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
)

// TestMySQL_KeepsLongRequestValues stores the longest nonce, state, denial
// reason and acr the columns are declared for and reads them back whole.
func TestMySQL_KeepsLongRequestValues(t *testing.T) {
	t.Parallel()

	db := newMySQLDBFactory(t, false)(t)
	s, err := oidcsql.New(db, oidcsql.MySQL(), oidcsql.WithClock(&fixedClock{now: contract.Reference}))
	if err != nil {
		t.Fatalf("oidcsql.New: %v", err)
	}
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	ctx, now := t.Context(), contract.Reference
	expires := now.Add(time.Hour)
	const textBytes = 65535
	nonce, state, reason := strings.Repeat("n", textBytes), strings.Repeat("s", textBytes), strings.Repeat("r", textBytes)
	acr := strings.Repeat("\U0001F3EA", 255)
	must := func(step string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	}
	same := func(column, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: read %d bytes, want %d", column, len(got), len(want))
		}
	}

	must("save code", s.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{
		ID: "code", ClientID: "c", Subject: "u", GrantID: "g", Nonce: nonce, State: state, ACR: acr, CreatedAt: now, ExpiresAt: expires,
	}))
	code, err := s.AuthorizationCodes().Find(ctx, "code")
	must("find code", err)
	same("code nonce", code.Nonce, nonce)
	same("code state", code.State, state)
	same("code acr", code.ACR, acr)

	must("save refresh token", s.RefreshTokens().Save(ctx, &store.RefreshToken{
		ID: "refresh", ClientID: "c", Subject: "u", GrantID: "g", Nonce: nonce, ACR: acr, CreatedAt: now, ExpiresAt: expires,
	}))
	refresh, err := s.RefreshTokens().Find(ctx, "refresh")
	must("find refresh token", err)
	same("refresh token nonce", refresh.Nonce, nonce)
	same("refresh token acr", refresh.ACR, acr)

	must("save access token", s.OpaqueAccessTokens().Save(ctx, &store.OpaqueAccessToken{
		ID: "opaque", ClientID: "c", Subject: "u", GrantID: "g", ACR: acr, IssuedAt: now, ExpiresAt: expires,
	}))
	opaque, err := s.OpaqueAccessTokens().Find(ctx, "opaque")
	must("find access token", err)
	same("access token acr", opaque.ACR, acr)

	must("save grant", s.Grants().Save(ctx, &store.Grant{ID: "g", Subject: "u", ClientID: "c", ACR: acr, CreatedAt: now}))
	grant, err := s.Grants().Find(ctx, "g")
	must("find grant", err)
	same("grant acr", grant.ACR, acr)

	must("save session", s.Sessions().Save(ctx, &store.Session{
		ID: "session", Subject: "u", ACR: acr, AuthTime: now, CreatedAt: now, UpdatedAt: now, ExpiresAt: expires,
	}))
	session, err := s.Sessions().Find(ctx, "session")
	must("find session", err)
	same("session acr", session.ACR, acr)

	must("save device code", s.DeviceCodes().Save(ctx, &store.DeviceCode{
		ID: "device", UserCode: "BCDFGHJK", ClientID: "c", IssuedAt: now, ExpiresAt: expires,
	}))
	must("deny device code", s.DeviceCodes().Deny(ctx, "device", reason))
	device, err := s.DeviceCodes().FindByDeviceCode(ctx, "device")
	must("find device code", err)
	same("device code reason", device.DenyReason, reason)

	must("save CIBA request", s.CIBARequests().Save(ctx, &store.CIBARequest{
		ID: "ciba", ClientID: "c", Subject: "u", IssuedAt: now, ExpiresAt: expires,
	}))
	must("deny CIBA request", s.CIBARequests().Deny(ctx, "ciba", reason))
	ciba, err := s.CIBARequests().FindByAuthReqID(ctx, "ciba")
	must("find CIBA request", err)
	same("CIBA request reason", ciba.DenyReason, reason)
}
