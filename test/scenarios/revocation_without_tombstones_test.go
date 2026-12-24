package scenarios_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// noTombstones is a store without the optional GrantRevocations substore.
type noTombstones struct{ sweptStore }

func (noTombstones) GrantRevocations() store.GrantRevocationStore { return nil }

// newRevocableProvider returns an OP on s with the device-code client on it.
func newRevocableProvider(t *testing.T, s noTombstones, clock *advanceableClock, strategy op.AccessTokenRevocationStrategy) *devProvider {
	t.Helper()
	tk := testkit.NewProvider(t, testkit.WithClock(clock), testkit.WithOptions(
		op.WithStore(s), op.WithUserStore(s.Users()), op.WithFeature(feature.Introspect),
		op.WithDeviceCodeGrant(op.DeviceCodeGrant{}), op.WithAccessTokenRevocationStrategy(strategy),
	))
	tk.Store = s.Store
	hash, err := op.HashClientSecret(devClientSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	return &devProvider{tk: tk, client: tk.RegisterClient(t, testkit.ClientFixture{
		ID: "dev-rp", SecretHash: hash, Scopes: []string{"openid", "offline_access"},
		TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes:              []string{"authorization_code", "refresh_token", devURNDeviceCode},
	})}
}

// TestScenario_REV_026_CodeEndsWithTheGrantRecord revokes a grant on an OP
// that has no tombstone store. A device_code redemption recorded the grant, a
// silent authorization is issued a code under it, and nothing that came from
// that code may work once the revocation has returned.
func TestScenario_REV_026_CodeEndsWithTheGrantRecord(t *testing.T) {
	t.Parallel()
	const (
		issuedBefore   = "issued before the revocation"
		issuedDuring   = "issued during the revocation"
		redeemedDuring = "redeemed during the revocation"
	)
	revocations := map[string]func(context.Context, *devProvider, noTombstones, *advanceableClock, string) error{
		"RevokeSubject": func(ctx context.Context, p *devProvider, _ noTombstones, _ *advanceableClock, _ string) error {
			return p.tk.OP.RevokeSubject(ctx, scenariokit.DefaultSubject)
		},
		"device revocation": func(ctx context.Context, _ *devProvider, s noTombstones, clock *advanceableClock, device string) error {
			return devicecodekit.Revoke(ctx, &devicecodekit.Deps{
				DeviceCodes: s.DeviceCodes(), AccessTokens: s.AccessTokens(), OpaqueAccessTokens: s.OpaqueAccessTokens(),
				RefreshTokens: s.RefreshTokens(), Grants: s.Grants(), Clock: clock,
			}, device, devicecodekit.DenyReasonUserRevokedDevice)
		},
	}
	for revocation, revoke := range revocations {
		for _, strategy := range []op.AccessTokenRevocationStrategy{op.RevocationStrategyJTIRegistry, op.RevocationStrategyNone} {
			for _, moment := range []string{issuedBefore, issuedDuring, redeemedDuring} {
				t.Run(revocation+"/"+strategy.String()+"/"+moment, func(t *testing.T) {
					t.Parallel()
					ctx := context.Background()
					clock := newAdvanceableClock(time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC))
					var hook func()
					s := noTombstones{sweptStore{inmem.New(inmem.WithClock(clock)), &hook}}
					p := newRevocableProvider(t, s, clock, strategy)

					device := p.issueDeviceCode(t, "openid offline_access")
					p.approveDeviceCodeAt(t, device, scenariokit.DefaultSubject, clock.Now())
					status, body := p.tokenForm(t, url.Values{"grant_type": {devURNDeviceCode}, "device_code": {device}})
					if status != http.StatusOK {
						t.Fatalf("device_code redemption: %d %v", status, body)
					}
					deviceRefresh, _ := body["refresh_token"].(string)
					grants, err := s.Grants().ListBySubject(ctx, scenariokit.DefaultSubject)
					if err != nil || len(grants) != 1 {
						t.Fatalf("grants = %v, %v, want the one of the device", grants, err)
					}

					var code string
					var tok scenariokit.TokenResponse
					pkce := scenariokit.NewPKCEPair("")
					redirect := p.client.RedirectURIs[0]
					authorize := func() {
						clock.Advance(time.Second)
						code = scenariokit.RunCodeFlow(t, p.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
							ClientID: p.client.ID, RedirectURI: redirect, Scope: "openid offline_access", PKCE: pkce,
						}).Code
						clock.Advance(time.Second)
					}
					exchange := func() {
						tok = scenariokit.ExchangeCode(t, p.tk, scenariokit.ExchangeCodeRequest{
							Code: code, RedirectURI: redirect, Verifier: pkce.Verifier,
							ClientID: p.client.ID, ClientSecret: devClientSecret,
						})
					}
					switch moment {
					case issuedBefore:
						authorize()
					case issuedDuring:
						hook = authorize
					case redeemedDuring:
						hook = func() { authorize(); exchange() }
					}
					if err := revoke(ctx, p, s, clock, device); err != nil {
						t.Fatalf("revocation: %v", err)
					}
					if code == "" {
						t.Fatal("no code was issued")
					}
					if _, err := s.Grants().Find(ctx, grants[0].ID); !errors.Is(err, store.ErrNotFound) {
						t.Errorf("grant record after the revocation: %v, want ErrNotFound", err)
					}
					sdExpectInactive(t, p.tk, deviceRefresh, p.client.ID, devClientSecret)

					clock.Advance(time.Second)
					if moment != redeemedDuring {
						exchange()
						sdExpectInvalidGrant(t, "authorization_code", tok.StatusCode, tok.Raw)
						return
					}
					if tok.StatusCode != http.StatusOK || tok.RefreshToken == "" {
						t.Fatalf("exchange during the revocation: %d %v", tok.StatusCode, tok.Raw)
					}
					during, err := s.Store.RefreshTokens().Find(ctx, tok.RefreshToken)
					if err != nil {
						t.Fatalf("RefreshTokens.Find: %v", err)
					}
					if during.GrantID != grants[0].ID || during.Origin != store.RefreshOriginAuthCode {
						t.Errorf("refresh token of grant %q, origin %q, want %q, %q",
							during.GrantID, during.Origin, grants[0].ID, store.RefreshOriginAuthCode)
					}
					sdExpectInactive(t, p.tk, tok.RefreshToken, p.client.ID, devClientSecret)
					status, body = sdRefresh(t, p.tk, tok.RefreshToken, p.client.ID, devClientSecret)
					sdExpectInvalidGrant(t, "refresh", status, body)
				})
			}
		}
	}
}
