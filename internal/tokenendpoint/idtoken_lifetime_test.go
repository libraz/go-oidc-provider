package tokenendpoint_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestIDTokenLifetime pins that every grant that issues an id_token gives it
// the same ten-minute lifetime.
func TestIDTokenLifetime(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, claims map[string]any) {
		t.Helper()
		exp, _ := claims["exp"].(float64)
		iat, _ := claims["iat"].(float64)
		if iat == 0 || exp-iat != (10*time.Minute).Seconds() {
			t.Errorf("exp=%v iat=%v, want a ten-minute lifetime", claims["exp"], claims["iat"])
		}
	}
	for _, grantType := range []string{"authorization_code", "refresh_token", "device_code", "ciba"} {
		t.Run(grantType, func(t *testing.T) {
			t.Parallel()
			h := newScopeClaimsHarness(t, nil, true)
			check(t, h.redeem(t, grantType, []string{"openid"}, "", nil))
		})
	}
	t.Run("custom grant", func(t *testing.T) {
		t.Parallel()
		const grantURN = "urn:example:grant-type:id-token-lifetime"
		clock := fixedClock{now: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}
		prov := testkit.NewProvider(t, testkit.WithClock(clock), testkit.WithOptions(op.WithCustomGrant(&recordingGrant{
			name: grantURN,
			response: op.CustomGrantResponse{
				AccessToken: "test-access-token",
				Subject:     op.Subject("user-1"),
				AuthTime:    clock.now.Add(-time.Minute),
				Scope:       []string{"openid"},
			},
		})))
		f := &fixture{prov: prov, endpoint: prov.Server.URL + "/oidc/token", clock: clock}
		client, secret := customGrantClient(t, prov, grantURN, []string{"openid"}, nil)
		resp := f.post(t, url.Values{"grant_type": {grantURN}}, client.ID, secret)
		defer resp.Body.Close()
		body := decodeJSON(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d want 200 body=%v", resp.StatusCode, body)
		}
		idToken, _ := body["id_token"].(string)
		check(t, decodeIDTokenClaims(t, idToken))
	})
}
