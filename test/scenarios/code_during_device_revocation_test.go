package scenarios_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/devicecode"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestDeviceRevoke_CodeIssuedWhileItRuns signs the user in to the client while
// devicecodekit.Revoke works on the grant their device got. /authorize issues
// the code under that grant, and no credential of it may outlive the call.
func TestDeviceRevoke_CodeIssuedWhileItRuns(t *testing.T) {
	t.Parallel()
	for name, redeemDuring := range map[string]bool{
		"redeemed during the revocation": true,
		"redeemed after the revocation":  false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			clock := newAdvanceableClock(time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC))
			p := newDevProviderWithResources(t, []string{"openid", "offline_access"}, nil,
				testkit.WithClock(clock), testkit.WithOptions(op.WithFeature(feature.Introspect)))
			device := p.issueDeviceCode(t, "openid offline_access")
			p.approveDeviceCodeAt(t, device, scenariokit.DefaultSubject, clock.Now())
			if status, body := p.tokenForm(t, url.Values{"grant_type": {devURNDeviceCode}, "device_code": {device}}); status != http.StatusOK {
				t.Fatalf("device_code redemption: %d %v", status, body)
			}

			var code string
			var tok scenariokit.TokenResponse
			pkce := scenariokit.NewPKCEPair("")
			redirect := p.client.RedirectURIs[0]
			exchange := func() scenariokit.TokenResponse {
				return scenariokit.ExchangeCode(t, p.tk, scenariokit.ExchangeCodeRequest{
					Code: code, RedirectURI: redirect, Verifier: pkce.Verifier,
					ClientID: p.client.ID, ClientSecret: devClientSecret,
				})
			}
			hook := func() {
				clock.Advance(time.Second)
				code = scenariokit.RunCodeFlow(t, p.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
					ClientID: p.client.ID, RedirectURI: redirect, Scope: "openid offline_access", PKCE: pkce,
				}).Code
				clock.Advance(time.Second)
				if redeemDuring {
					tok = exchange()
				}
			}
			refresh := p.tk.Store.RefreshTokens()
			deps := &devicecodekit.Deps{
				DeviceCodes:        p.tk.Store.DeviceCodes(),
				AccessTokens:       p.tk.Store.AccessTokens(),
				OpaqueAccessTokens: p.tk.Store.OpaqueAccessTokens(),
				RefreshTokens:      sweptTokens{refresh, refresh.(store.RefreshRetryResponseStore), &hook},
				GrantRevocations:   p.tk.Store.GrantRevocations(),
				Grants:             p.tk.Store.Grants(),
				Clock:              clock,
			}
			if err := devicecodekit.Revoke(ctx, deps, device, devicecodekit.DenyReasonUserRevokedDevice); err != nil {
				t.Fatalf("Revoke: %v", err)
			}
			if code == "" {
				t.Fatal("no code was issued during the revocation")
			}
			if _, err := p.tk.Store.Grants().Find(ctx, devicecode.GrantID(device)); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("grant record after Revoke: %v, want ErrNotFound", err)
			}
			clock.Advance(time.Second)
			if !redeemDuring {
				tok = exchange()
				sdExpectInvalidGrant(t, "authorization_code", tok.StatusCode, tok.Raw)
				return
			}
			if tok.StatusCode != http.StatusOK || tok.RefreshToken == "" {
				t.Fatalf("exchange during the revocation: %d %v", tok.StatusCode, tok.Raw)
			}
			during, err := refresh.Find(ctx, tok.RefreshToken)
			if err != nil {
				t.Fatalf("RefreshTokens.Find: %v", err)
			}
			if during.GrantID != devicecode.GrantID(device) {
				t.Fatalf("the code was issued under grant %q, want the one of the device", during.GrantID)
			}
			sdExpectInactive(t, p.tk, tok.AccessToken, p.client.ID, devClientSecret)
			sdExpectInactive(t, p.tk, tok.RefreshToken, p.client.ID, devClientSecret)
			status, body := sdRefresh(t, p.tk, tok.RefreshToken, p.client.ID, devClientSecret)
			sdExpectInvalidGrant(t, "refresh", status, body)
		})
	}
}
