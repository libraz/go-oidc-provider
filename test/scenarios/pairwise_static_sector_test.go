package scenarios_test

// Catalog: test/scenarios/catalog/pairwise.yaml (PW-16, PW-17)
// Spec: OIDC Core 1.0 §8.1

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestScenario_PW_16_StaticSectorKeepsTheSubOfItsHost gives static native
// clients a SectorIdentifierURI. A client stored without one, as v1.5 stored
// it, keeps its sub and its refresh token when the field names the host of its
// redirect URI. The expected values were issued by v1.5.0.
//
// Spec: OIDC Core 1.0 §8.1.
func TestScenario_PW_16_StaticSectorKeepsTheSubOfItsHost(t *testing.T) {
	t.Parallel()

	const id = "native"
	for name, tc := range map[string]struct{ redirect, sector, sub string }{
		"IPv4 loopback": {"http://127.0.0.1:8080/cb", "https://127.0.0.1/", "2a7csu_3Oc2X4JtSkeFjH76TRg7HqmjYnv46DpvUCBw"},
		"IPv6 loopback": {"http://[::1]:8080/cb", "https://[::1]/", "SWAg46r8E4Lo0SFn02DGtA5jvpukdZlVqBoiHOvnWXQ"},
		"localhost":     {"http://localhost:8080/cb", "https://localhost/", "j9BcvwEhE6PBdMEeIyz6tjXMgGoP7VTfnWH6H5AeWSA"},
		"private-use scheme": {
			"com.example.app://Site.example/cb", "https://site.example/sector.json", "ABk8bqQTdDLmWDWhMCB9ZgOxjGGu5iAcSeQKrNNZna4",
		},
		"another host": {"http://127.0.0.1:8080/cb", "https://rp.example.com:8443/sector.json", "x_zN2s69Yv5CNfd7RPPCktgKyyRjwNYSa_iRhqso_zg"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			seed := op.PublicClient{
				ID: id, ApplicationType: "native", RedirectURIs: []string{tc.redirect},
				Scopes: []string{"openid", "offline_access"}, SubjectType: "pairwise",
			}
			stored := testkit.NewProvider(t, testkit.WithOptions(op.WithPairwiseSubject(pwPairwiseSalt), op.WithAllowLocalhostRedirectURIs()))
			if err := stored.Store.RegisterClient(t.Context(), &store.Client{
				ID: id, ApplicationType: "native", RedirectURIs: seed.RedirectURIs, Scopes: seed.Scopes, SubjectType: "pairwise",
				GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"},
				TokenEndpointAuthMethod: "none", PublicClient: true, Source: store.ClientSourceStatic,
			}); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			before := staticSectorSignIn(t, stored, id, tc.redirect)

			seed.SectorIdentifierURI = tc.sector
			results, err := op.SyncStaticClients(t.Context(), stored.Store, seed)
			if err != nil || len(results) != 1 || results[0].Action != op.StaticClientUpdated {
				t.Fatalf("SyncStaticClients = %v, %v; want one update", results, err)
			}
			tk := testkit.NewProvider(t, testkit.WithOptions(
				op.WithStore(stored.Store), op.WithUserStore(stored.Store.Users()),
				op.WithPairwiseSubject(pwPairwiseSalt), op.WithAllowLocalhostRedirectURIs(), op.WithStaticClients(seed),
			))
			if got := idTokenSub(t, staticSectorSignIn(t, tk, id, tc.redirect)); got != tc.sub {
				t.Errorf("sub = %v, want %s", got, tc.sub)
			}

			refresh, _ := before["refresh_token"].(string)
			got := postRefreshTokenForm(t, tk, url.Values{
				"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {id},
			}, "", "")
			if idTokenSub(t, before) != tc.sub {
				if got.StatusCode != http.StatusBadRequest || got.Raw["error"] != "invalid_grant" {
					t.Errorf("refresh token of the earlier sub: %d %v, want 400 invalid_grant", got.StatusCode, got.Raw)
				}
				return
			}
			if got.StatusCode != http.StatusOK || idTokenSub(t, got.Raw) != tc.sub {
				t.Errorf("refresh: %d %v, want 200 with sub %s", got.StatusCode, got.Raw, tc.sub)
			}
		})
	}
}

func staticSectorSignIn(t *testing.T, tk *testkit.Provider, id, redirect string) map[string]any {
	t.Helper()
	pkce := scenariokit.NewPKCEPair("")
	flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: id, RedirectURI: redirect, Scope: "openid offline_access", PKCE: pkce,
	})
	got := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: redirect, Verifier: pkce.Verifier, Extra: url.Values{"client_id": {id}},
	})
	requireTokens(t, got.StatusCode, got.Raw)
	return got.Raw
}

// TestScenario_PW_17_StaticClientWithoutRedirectURIGetsASub signs a user in at
// a client that uses only the device code grant: its sector is the host of
// SectorIdentifierURI, shared with a redirect client on that host.
//
// Spec: OIDC Core 1.0 §8.1.
func TestScenario_PW_17_StaticClientWithoutRedirectURIGetsASub(t *testing.T) {
	t.Parallel()

	const webURI = "https://rp.example.com/cb"
	hash, err := op.HashClientSecret(devClientSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithPairwiseSubject(pwPairwiseSalt),
		op.WithDeviceCodeGrant(op.DeviceCodeGrant{}),
		op.WithStaticClients(
			op.ConfidentialClient{
				ID: "dev-rp", SecretHash: hash, GrantTypes: []string{devURNDeviceCode}, Scopes: []string{"openid"},
				SubjectType: "pairwise", SectorIdentifierURI: "https://rp.example.com/sector.json",
			},
			op.PublicClient{ID: "web", RedirectURIs: []string{webURI}, Scopes: []string{"openid", "offline_access"}, SubjectType: "pairwise"},
		),
	))
	p := &devProvider{tk: tk, client: &store.Client{ID: "dev-rp"}}
	code := p.issueDeviceCode(t, "openid")
	p.approveDeviceCode(t, code, scenariokit.DefaultSubject)
	status, body := p.tokenForm(t, url.Values{"grant_type": {devURNDeviceCode}, "device_code": {code}})
	if status != http.StatusOK {
		t.Fatalf("/token = %d %v", status, body)
	}
	if got, want := idTokenSub(t, body), idTokenSub(t, staticSectorSignIn(t, tk, "web", webURI)); got != want {
		t.Errorf("sub = %v, want %v as at the web client on the same host", got, want)
	}
}
