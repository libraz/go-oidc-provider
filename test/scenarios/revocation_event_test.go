package scenarios_test

import (
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// requireRevokedEvent revokes the token the mint function returns and requires
// one token.revoked event that names the client, the user and the token kind.
func requireRevokedEvent(t *testing.T, surface, subject string, mint func(*testing.T, *testkit.Provider, *store.Client, string) string) {
	t.Helper()
	events := scenariokit.NewAuditCapture()
	const secret = "rp-revoked-event-secret"
	hash, err := op.HashClientSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	tk := testkit.NewProvider(t, testkit.WithOptions(
		scenariokit.WithClientCredentials(), op.WithFeature(feature.Revoke), op.WithAuditLogger(events.Logger()),
	))
	rp := tk.RegisterClient(t, testkit.ClientFixture{
		ID: "rp-revoked-event", SecretHash: hash, RedirectURIs: []string{"https://rp.testkit.invalid/callback"},
		Scopes: []string{"openid", "offline_access", "api"}, TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: []string{"authorization_code", "refresh_token", "client_credentials"},
	})
	tk.Store.PutUser(t.Context(), &store.User{Subject: scenariokit.DefaultSubject})

	token := mint(t, tk, rp, secret)
	if status := postRevoke(t, tk, token, rp.ID, secret); status != http.StatusOK {
		t.Fatalf("/revoke = %d, want 200", status)
	}
	revoked := events.EventsByName("token.revoked")
	if len(revoked) != 1 {
		t.Fatalf("token.revoked events = %+v, want one", revoked)
	}
	extras := map[string]string{}
	for _, attr := range revoked[0].Attrs {
		if attr.Key == "extras" {
			for _, extra := range attr.Value.Group() {
				extras[extra.Key] = extra.Value.String()
			}
		}
	}
	if attrString(revoked[0], "client_id") != rp.ID || attrString(revoked[0], "actor_id") != subject || extras["surface"] != surface {
		t.Errorf("event = %+v, want client %q, actor %q, surface %q", revoked[0].Attrs, rp.ID, subject, surface)
	}
}

// mintCodeFlowTokens runs a code flow that also asks for a refresh token.
func mintCodeFlowTokens(t *testing.T, tk *testkit.Provider, rp *store.Client, secret string) scenariokit.TokenResponse {
	t.Helper()
	pkce := scenariokit.NewPKCEPair("")
	flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: rp.ID, RedirectURI: rp.RedirectURIs[0], Scope: "openid offline_access", PKCE: pkce,
	})
	tok := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: rp.RedirectURIs[0], Verifier: pkce.Verifier, ClientID: rp.ID, ClientSecret: secret,
	})
	if tok.AccessToken == "" || tok.RefreshToken == "" {
		t.Fatalf("/token = %d %v, want an access and a refresh token", tok.StatusCode, tok.Raw)
	}
	return tok
}

// TestScenario_REV_022_AccessTokenRevocationEvent revokes an access token a
// user approved.
//
// Spec: RFC 7009 §2.
func TestScenario_REV_022_AccessTokenRevocationEvent(t *testing.T) {
	t.Parallel()
	requireRevokedEvent(t, "jwt_access_token", scenariokit.DefaultSubject,
		func(t *testing.T, tk *testkit.Provider, rp *store.Client, secret string) string {
			t.Helper()
			return mintCodeFlowTokens(t, tk, rp, secret).AccessToken
		})
}

// TestScenario_REV_023_RefreshTokenRevocationEvent revokes a refresh token.
//
// Spec: RFC 7009 §2.
func TestScenario_REV_023_RefreshTokenRevocationEvent(t *testing.T) {
	t.Parallel()
	requireRevokedEvent(t, "refresh_chain", scenariokit.DefaultSubject,
		func(t *testing.T, tk *testkit.Provider, rp *store.Client, secret string) string {
			t.Helper()
			return mintCodeFlowTokens(t, tk, rp, secret).RefreshToken
		})
}

// TestScenario_REV_024_ClientCredentialsRevocationEvent revokes a token the
// client holds for itself.
//
// Spec: RFC 7009 §2.
func TestScenario_REV_024_ClientCredentialsRevocationEvent(t *testing.T) {
	t.Parallel()
	requireRevokedEvent(t, "jwt_access_token", "rp-revoked-event",
		func(t *testing.T, tk *testkit.Provider, rp *store.Client, secret string) string {
			t.Helper()
			return clientCredentialsToken(t, tk, rp.ID, secret, url.Values{"scope": {"api"}})
		})
}

// clientCredentialsToken returns the access token of a client_credentials
// request with the given extra parameters.
func clientCredentialsToken(t *testing.T, tk *testkit.Provider, clientID, secret string, extra url.Values) string {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}}
	maps.Copy(form, extra)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tk.Server.URL+"/oidc/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body := scenariokit.DecodeJSON(t, resp)
	token, _ := body["access_token"].(string)
	if token == "" {
		t.Fatalf("/token = %d %v, want an access token", resp.StatusCode, body)
	}
	return token
}
