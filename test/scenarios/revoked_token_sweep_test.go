package scenarios_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestRevokedToken_StaysRevokedAcrossExpirySweep pins that sweeping expired
// access-token records just after a revoked JWT access token's exp does not
// revive it at /userinfo, whose clock leeway still covers that instant.
//
// Spec: RFC 7009 §2.2, RFC 7519 §4.1.4.
func TestRevokedToken_StaysRevokedAcrossExpirySweep(t *testing.T) {
	t.Parallel()
	hash, err := op.HashClientSecret(gtmClientSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	clock := newAdvanceableClock(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC))
	tk := testkit.NewProvider(t, testkit.WithClock(clock), testkit.WithOptions(
		op.WithFeature(feature.Revoke),
		op.WithAccessTokenRevocationStrategy(op.RevocationStrategyJTIRegistry),
	))
	rp := tk.RegisterClient(t, testkit.ClientFixture{
		ID: gtmClientID, SecretHash: hash, RedirectURIs: []string{gtmCallback},
		Scopes:                  []string{"openid", "profile", "offline_access"},
		TokenEndpointAuthMethod: "client_secret_basic",
	})
	scenariokit.SeedSubject(t, tk, scenariokit.DefaultSubject)
	revoked := runGTMCodeFlow(t, tk, rp).AccessToken
	live := runGTMCodeFlow(t, tk, rp).AccessToken
	if status := postRevoke(t, tk, revoked, rp.ID, gtmClientSecret); status != http.StatusOK {
		t.Fatalf("/revoke status=%d want 200", status)
	}

	exp, _ := scenariokit.DecodeJWSClaims(t, revoked)["exp"].(float64)
	clock.Advance(time.Unix(int64(exp), 0).Add(10 * time.Second).Sub(clock.Now()))
	if status, _, _ := callUserinfo(t, tk, live); status != http.StatusOK {
		t.Fatalf("unrevoked token inside the leeway: status=%d want 200", status)
	}
	if _, err := tk.Store.AccessTokens().GC(t.Context(), clock.Now()); err != nil {
		t.Fatalf("GC: %v", err)
	}
	if status, _, _ := callUserinfo(t, tk, revoked); status != http.StatusUnauthorized {
		t.Errorf("revoked token after the sweep: status=%d want 401", status)
	}
}
