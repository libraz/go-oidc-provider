package devicecodekit_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// The wrappers stand in for an embedder's own backends: a nil pointer to one
// is a non-nil interface value that panics on first use.
type (
	wrappedAccessTokens     struct{ store.AccessTokenRegistry }
	wrappedGrantRevocations struct{ store.GrantRevocationStore }
	wrappedOpaqueTokens     struct{ store.OpaqueAccessTokenStore }
	wrappedRefreshTokens    struct{ store.RefreshTokenStore }
	wrappedGrants           struct{ store.GrantStore }
	wrappedLimiter          struct{ devicecodekit.AttemptLimiter }
)

// TestRevoke_TypedNilBackendIsAbsent pins that a nil pointer held in an
// optional backend field behaves as the field left unset.
func TestRevoke_TypedNilBackendIsAbsent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		set  func(*devicecodekit.Deps)
		want error
	}{
		{"jti registry", func(d *devicecodekit.Deps) {
			d.RevocationStrategy = store.RevocationStrategyJTIRegistry
			d.AccessTokens = (*wrappedAccessTokens)(nil)
		}, devicecodekit.ErrMissingRevocationBackend},
		{"tombstone and its fallback", func(d *devicecodekit.Deps) {
			d.RevocationStrategy = store.RevocationStrategyGrantTombstone
			d.GrantRevocations = (*wrappedGrantRevocations)(nil)
			d.AccessTokens = (*wrappedAccessTokens)(nil)
		}, devicecodekit.ErrMissingRevocationBackend},
		{"opaque tokens", func(d *devicecodekit.Deps) { d.OpaqueAccessTokens = (*wrappedOpaqueTokens)(nil) }, nil},
		{"refresh tokens", func(d *devicecodekit.Deps) { d.RefreshTokens = (*wrappedRefreshTokens)(nil) }, nil},
		{"grants", func(d *devicecodekit.Deps) { d.Grants = (*wrappedGrants)(nil) }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ds := inmem.New().DeviceCodes()
			makePendingRecord(t, ds, "dev-typed-nil", "ABCDEFGH")
			deps := &devicecodekit.Deps{DeviceCodes: ds, RevocationStrategy: store.RevocationStrategyNone}
			tc.set(deps)
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Revoke panicked: %v", r)
				}
			}()
			err := devicecodekit.Revoke(context.Background(), deps, "dev-typed-nil", devicecodekit.DenyReasonUserRevokedDevice)
			if !errors.Is(err, tc.want) {
				t.Errorf("Revoke err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestVerifyUserCodeByAttemptKey_TypedNilLimiterIsAbsent pins that a nil
// pointer in AttemptLimiter selects the built-in limiter.
func TestVerifyUserCodeByAttemptKey_TypedNilLimiterIsAbsent(t *testing.T) {
	t.Parallel()
	ds := inmem.New().DeviceCodes()
	makePendingRecord(t, ds, "dev-typed-nil", "ABCDEFGH")
	deps := &devicecodekit.Deps{DeviceCodes: ds, AttemptLimiter: (*wrappedLimiter)(nil)}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("VerifyUserCodeByAttemptKey panicked: %v", r)
		}
	}()
	if _, err := devicecodekit.VerifyUserCodeByAttemptKey(context.Background(), deps, "key", "ABCDEFGH"); err != nil {
		t.Errorf("err = %v, want nil", err)
	}
}
