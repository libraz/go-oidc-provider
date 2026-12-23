package tokenendpoint_test

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// registeredTokens records what the token endpoint registers.
type registeredTokens struct {
	store.AccessTokenRegistry
	records []store.AccessTokenRecord
}

func (r *registeredTokens) Register(ctx context.Context, rec store.AccessTokenRecord) error {
	r.records = append(r.records, rec)
	return r.AccessTokenRegistry.Register(ctx, rec)
}

// TestJTIRegistry_RowOutlivesVerifierLeeway pins that a sweep of expired rows
// cannot revive a revoked JWT access token: the row stays for as long as a
// verifier's leeway still accepts the token past its exp.
func TestJTIRegistry_RowOutlivesVerifierLeeway(t *testing.T) {
	t.Parallel()
	for _, grantType := range []string{"authorization_code", "refresh_token", "device_code", "ciba"} {
		t.Run(grantType, func(t *testing.T) {
			t.Parallel()
			h := newScopeClaimsHarness(t, nil, true)
			registry := &registeredTokens{AccessTokenRegistry: h.store.AccessTokens()}
			h.deps.AccessTokens = registry
			h.deps.RevocationStrategy = store.RevocationStrategyJTIRegistry
			h.redeem(t, grantType, []string{"openid"}, "", nil)
			if len(registry.records) != 1 {
				t.Fatalf("registered %d access tokens, want 1", len(registry.records))
			}
			requireRevokedThroughLeeway(t, h.deps.AccessTokens, registry.records[0].JTI, h.clock.now.Add(5*time.Minute))
		})
	}
	t.Run("jwt-bearer", func(t *testing.T) {
		t.Parallel()
		f := newJBFixture(t)
		f.deps.RevocationStrategy = store.RevocationStrategyJTIRegistry
		_, claims := f.expectOK(t, f.post(t, jbClient, jbForm(f.plain(t, "alice"))))
		requireRevokedThroughLeeway(t, f.deps.AccessTokens, claims.JTI, time.Unix(claims.ExpiresAt, 0))
	})
}

// requireRevokedThroughLeeway revokes jti, sweeps at every second the
// verifiers still accept a token expiring at exp, and requires the
// revocation to hold after each sweep.
func requireRevokedThroughLeeway(t *testing.T, registry store.AccessTokenRegistry, jti string, exp time.Time) {
	t.Helper()
	ctx := t.Context()
	if err := registry.RevokeByJTI(ctx, jti); err != nil {
		t.Fatalf("RevokeByJTI: %v", err)
	}
	for past := time.Duration(0); past <= tokens.DefaultLeeway; past += time.Second {
		if _, err := registry.GC(ctx, exp.Add(past)); err != nil {
			t.Fatalf("GC: %v", err)
		}
		revoked, ok := revocation.JWTAccessTokenRevoked(ctx, revocation.JWTRevocationOpts{
			AccessTokens:       registry,
			RevocationStrategy: store.RevocationStrategyJTIRegistry,
		}, &tokens.AccessTokenClaims{JTI: jti})
		if !ok || !revoked {
			t.Fatalf("sweep at exp+%s: revoked=%v ok=%v, want the revocation to hold", past, revoked, ok)
		}
	}
}
