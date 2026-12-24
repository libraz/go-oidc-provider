package devicecodekit_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/devicecode"
	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// tickingClock is a clock the test moves.
type tickingClock struct{ now time.Time }

func (c *tickingClock) Now() time.Time { return c.now }

// failingOnce refuses the first grant tombstone, as an unreachable store does.
type failingOnce struct {
	store.GrantRevocationStore
	failed bool
}

var errTombstone = errors.New("connection reset")

func (s *failingOnce) RevokeGrant(ctx context.Context, t store.GrantTombstone) error {
	if !s.failed {
		s.failed = true
		return errTombstone
	}
	return s.GrantRevocationStore.RevokeGrant(ctx, t)
}

const redeemedCode = "dev-redeemed"

// redeemedDevice is a device code that was approved and redeemed: its grant
// holds a refresh token, an opaque access token and a consent record.
func redeemedDevice(t *testing.T) (*inmem.Store, *tickingClock, *devicecodekit.Deps, *captureEmitter) {
	t.Helper()
	ctx := t.Context()
	clock := &tickingClock{now: verificationNow}
	s := inmem.New(inmem.WithClock(clock))
	codes := newPendingDeviceCode(t, s, redeemedCode, "BCDFGHJK")
	grantID := devicecode.GrantID(redeemedCode)
	var consumeErr error
	if err := codes.Approve(ctx, redeemedCode, "user-1", clock.now); err == nil {
		_, consumeErr = codes.Consume(ctx, redeemedCode)
	} else {
		t.Fatalf("Approve: %v", err)
	}
	if err := errors.Join(
		consumeErr,
		s.OpaqueAccessTokens().Save(ctx, &store.OpaqueAccessToken{
			ID: "opaque", GrantID: grantID, ClientID: "client-1", IssuedAt: clock.now, ExpiresAt: clock.now.Add(24 * time.Hour),
		}),
		s.RefreshTokens().Save(ctx, &store.RefreshToken{
			ID: "refresh", GrantID: grantID, ClientID: "client-1", Subject: "user-1",
			Origin: store.RefreshOriginDeviceCode, CreatedAt: clock.now, ExpiresAt: clock.now.Add(720 * time.Hour),
		}),
		s.Grants().Save(ctx, &store.Grant{ID: grantID, Subject: "user-1", ClientID: "client-1", CreatedAt: clock.now}),
	); err != nil {
		t.Fatalf("seed: %v", err)
	}
	emitter := &captureEmitter{}
	deps := &devicecodekit.Deps{
		DeviceCodes:        codes,
		OpaqueAccessTokens: s.OpaqueAccessTokens(),
		RefreshTokens:      s.RefreshTokens(),
		Grants:             s.Grants(),
		GrantRevocations:   s.GrantRevocations(),
		AccessTokenTTL:     time.Hour,
		Clock:              clock,
	}
	deps.SetAuditEmitter(emitter)
	return s, clock, deps, emitter
}

func revokeRedeemed(t *testing.T, deps *devicecodekit.Deps) error {
	t.Helper()
	return devicecodekit.Revoke(t.Context(), deps, redeemedCode, devicecodekit.DenyReasonUserRevokedDevice)
}

func assertNothingLive(t *testing.T, s *inmem.Store, issuedAt time.Time) {
	t.Helper()
	ctx := t.Context()
	grantID := devicecode.GrantID(redeemedCode)
	if revoked, err := s.GrantRevocations().IsRevoked(ctx, grantID, "jwt", issuedAt); err != nil || !revoked {
		t.Errorf("JWT access token: revoked = %v, %v, want true", revoked, err)
	}
	if at, err := s.OpaqueAccessTokens().Find(ctx, "opaque"); err != nil || !at.Revoked {
		t.Errorf("opaque access token = %+v, %v, want revoked", at, err)
	}
	if rt, err := s.RefreshTokens().Find(ctx, "refresh"); err != nil || !rt.Revoked {
		t.Errorf("refresh token = %+v, %v, want revoked", rt, err)
	}
	if g, err := s.Grants().Find(ctx, grantID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("consent record = %+v, %v, want none", g, err)
	}
}

// A user removes the device long after approving it, when the short-lived
// device code record is gone and its tokens are not.
func TestRevoke_AfterTheRecordExpired(t *testing.T) {
	t.Parallel()
	s, clock, deps, emitter := redeemedDevice(t)
	clock.now = clock.now.Add(2 * time.Hour)
	if err := revokeRedeemed(t, deps); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	assertNothingLive(t, s, clock.now)
	if n := len(emitter.snapshot()); n != 1 || !emitter.containsName("device_code.revoked") {
		t.Errorf("events = %v, want one device_code.revoked", emitter.names())
	}

	// Nothing of the device code is left, so it is unknown from here on.
	if err := revokeRedeemed(t, deps); !errors.Is(err, devicecodekit.ErrUnknownDeviceCode) {
		t.Errorf("second Revoke: err = %v, want ErrUnknownDeviceCode", err)
	}
	if n := len(emitter.snapshot()); n != 1 {
		t.Errorf("events after the second Revoke = %v, want no further one", emitter.names())
	}
}

// A cascade that failed while the record was live is finished by a retry
// after the record expired.
func TestRevoke_RetryAfterTheRecordExpired(t *testing.T) {
	t.Parallel()
	s, clock, deps, emitter := redeemedDevice(t)
	deps.GrantRevocations = &failingOnce{GrantRevocationStore: s.GrantRevocations()}
	if err := revokeRedeemed(t, deps); !errors.Is(err, errTombstone) {
		t.Fatalf("first Revoke: err = %v, want the store's failure", err)
	}
	clock.now = clock.now.Add(11 * time.Minute)
	if err := revokeRedeemed(t, deps); err != nil {
		t.Fatalf("retry: %v", err)
	}
	assertNothingLive(t, s, verificationNow)
	if n := len(emitter.snapshot()); n != 2 {
		t.Errorf("events = %v, want one per call", emitter.names())
	}
}

// A cascade that fails after the record expired reports the failure, so the
// caller knows to retry.
func TestRevoke_CascadeFailureAfterTheRecordExpired(t *testing.T) {
	t.Parallel()
	s, clock, deps, emitter := redeemedDevice(t)
	deps.GrantRevocations = &failingOnce{GrantRevocationStore: s.GrantRevocations()}
	clock.now = clock.now.Add(2 * time.Hour)
	if err := revokeRedeemed(t, deps); !errors.Is(err, errTombstone) {
		t.Fatalf("Revoke: err = %v, want the store's failure", err)
	}
	if !emitter.containsName("device_code.revoked") {
		t.Errorf("events = %v, want the incomplete cascade recorded", emitter.names())
	}
	if err := revokeRedeemed(t, deps); err != nil {
		t.Fatalf("retry: %v", err)
	}
	assertNothingLive(t, s, clock.now)
}

// A Deps that cannot revoke JWT access tokens is a mistake in the wiring, so
// it is reported for a device code that never existed too.
func TestRevoke_UnknownCodeWithoutATombstoneStore(t *testing.T) {
	t.Parallel()
	_, _, deps, _ := redeemedDevice(t)
	deps.GrantRevocations = nil
	err := devicecodekit.Revoke(t.Context(), deps, "dev-never-issued", devicecodekit.DenyReasonUserRevokedDevice)
	if !errors.Is(err, devicecodekit.ErrMissingRevocationBackend) {
		t.Errorf("Revoke = %v, want ErrMissingRevocationBackend", err)
	}
}

// The event tells what became of the grant tombstone under every strategy,
// and which of its writes failed.
func TestRevoke_ReportsTheGrantTombstone(t *testing.T) {
	t.Parallel()
	for _, strategy := range []store.AccessTokenRevocationStrategy{
		store.RevocationStrategyGrantTombstone, store.RevocationStrategyJTIRegistry, store.RevocationStrategyNone,
	} {
		for _, down := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/down=%t", strategy, down), func(t *testing.T) {
				t.Parallel()
				s, clock, deps, emitter := redeemedDevice(t)
				deps.RevocationStrategy = strategy
				deps.AccessTokens = s.AccessTokens()
				if down {
					deps.GrantRevocations = &failingOnce{GrantRevocationStore: s.GrantRevocations()}
				}
				if err := revokeRedeemed(t, deps); errors.Is(err, errTombstone) != down {
					t.Fatalf("Revoke: %v", err)
				}
				extras := emitter.snapshot()[0].Extras
				if extras["grant_tombstone_written"] != !down || extras["cascade_complete"] != !down {
					t.Errorf("extras = %v, want grant_tombstone_written and cascade_complete %t", extras, !down)
				}
				if _, attempted := extras["grant_record_deleted"]; attempted == down {
					t.Errorf("extras = %v, want the record deleted only after a complete cascade", extras)
				}
				if !down {
					assertNothingLive(t, s, clock.now)
				}
			})
		}
	}
}

var errStoreDown = errors.New("store down")

// lostDelete deletes the record a second later than it was asked to, and the
// store goes down with the answer.
type lostDelete struct {
	store.GrantStore
	clock *tickingClock
	down  *bool
}

func (s lostDelete) Delete(ctx context.Context, id string) error {
	if err := s.GrantStore.Delete(ctx, id); err != nil {
		return err
	}
	s.clock.now = s.clock.now.Add(time.Second)
	*s.down = true
	return errStoreDown
}

type sweepUntilDown struct {
	store.RefreshTokenStore
	down *bool
}

func (s sweepUntilDown) RevokeByGrant(ctx context.Context, grantID string) error {
	if *s.down {
		return errStoreDown
	}
	return s.RefreshTokenStore.RevokeByGrant(ctx, grantID)
}

type tombstoneTimes struct {
	store.GrantRevocationStore
	at *[]time.Time
}

func (s tombstoneTimes) RevokeGrant(ctx context.Context, t store.GrantTombstone) error {
	*s.at = append(*s.at, t.RevokedAt)
	return s.GrantRevocationStore.RevokeGrant(ctx, t)
}

// What fails from the deletion of the grant record on is in the event, and
// the second tombstone carries the time of [devicecodekit.Deps.Clock].
func TestRevoke_ReportsAFailureAfterTheFirstCascade(t *testing.T) {
	t.Parallel()
	_, clock, deps, emitter := redeemedDevice(t)
	var down bool
	var at []time.Time
	deps.Grants = lostDelete{deps.Grants, clock, &down}
	deps.RefreshTokens = sweepUntilDown{deps.RefreshTokens, &down}
	deps.GrantRevocations = tombstoneTimes{deps.GrantRevocations, &at}
	start := clock.now
	if err := revokeRedeemed(t, deps); !errors.Is(err, errStoreDown) {
		t.Fatalf("Revoke: err = %v, want the store's failure", err)
	}
	extras := emitter.snapshot()[0].Extras
	for key, want := range map[string]any{
		"cascade_complete":               false,
		"grant_record_deleted":           false,
		"refresh_token_cascade_complete": false,
		"grant_tombstone_written":        true,
		"revoked_opaque_access_tokens":   1,
	} {
		if extras[key] != want {
			t.Errorf("extras[%q] = %v, want %v", key, extras[key], want)
		}
	}
	if want := []time.Time{start, start.Add(time.Second)}; !slices.EqualFunc(at, want, time.Time.Equal) {
		t.Errorf("tombstones at %v, want %v", at, want)
	}
}
