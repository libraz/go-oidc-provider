package revocation_test

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// opaqueSweepHook runs after once the opaque access-token sweep returned.
type opaqueSweepHook struct {
	store.OpaqueAccessTokenStore
	after func()
}

func (s opaqueSweepHook) RevokeByGrant(ctx context.Context, grantID string) (int, error) {
	n, err := s.OpaqueAccessTokenStore.RevokeByGrant(ctx, grantID)
	s.after()
	return n, err
}

// jwtSweepHook runs after once the JWT registry sweep returned.
type jwtSweepHook struct {
	store.AccessTokenRegistry
	after func()
}

func (s jwtSweepHook) RevokeByGrant(ctx context.Context, grantID string) (int, error) {
	n, err := s.AccessTokenRegistry.RevokeByGrant(ctx, grantID)
	s.after()
	return n, err
}

// refreshSweepHook runs after once the refresh-token sweep returned.
type refreshSweepHook struct {
	store.RefreshTokenStore
	after func()
}

func (s refreshSweepHook) RevokeByGrant(ctx context.Context, grantID string) error {
	err := s.RefreshTokenStore.RevokeByGrant(ctx, grantID)
	s.after()
	return err
}

// An exchange that persists its credential just behind a sweep asks next
// whether the grant is closed. Every sweep of a closing teardown must
// therefore run on a grant that is closed already.
func TestTeardownClosesIssuanceBeforeEverySweep(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, c := range map[string]struct {
		strategy store.AccessTokenRevocationStrategy
		sweeps   []string
	}{
		"grant_tombstone": {store.RevocationStrategyGrantTombstone, []string{"opaque", "refresh"}},
		"jti_registry":    {store.RevocationStrategyJTIRegistry, []string{"jwt", "opaque", "refresh"}},
		"none":            {store.RevocationStrategyNone, []string{"opaque", "refresh"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			s := inmem.New()
			closedAfter := map[string]bool{}
			observe := func(sweep string) func() {
				return func() {
					closed, err := s.GrantRevocations().(store.IssuanceRevocationChecker).
						IsIssuanceRevoked(ctx, "grant-1", now.Add(-time.Second))
					if err != nil {
						t.Errorf("IsIssuanceRevoked after the %s sweep: %v", sweep, err)
					}
					closedAfter[sweep] = closed
				}
			}
			out := revocation.Revoker{
				RefreshTokens:      refreshSweepHook{s.RefreshTokens(), observe("refresh")},
				OpaqueAccessTokens: opaqueSweepHook{s.OpaqueAccessTokens(), observe("opaque")},
				AccessTokens:       jwtSweepHook{s.AccessTokens(), observe("jwt")},
				GrantRevocations:   s.GrantRevocations(),
				Strategy:           c.strategy,
				Now:                now,
				TombstoneRetention: time.Hour,
			}.Run(ctx, revocation.WholeGrant("grant-1"))
			if !out.Complete() {
				t.Fatalf("Run: %v", out.Err())
			}
			if len(closedAfter) != len(c.sweeps) {
				t.Fatalf("sweeps run = %v, want %v", closedAfter, c.sweeps)
			}
			for _, sweep := range c.sweeps {
				if !closedAfter[sweep] {
					t.Errorf("grant still open to issuance when the %s sweep returned", sweep)
				}
			}
		})
	}
}
