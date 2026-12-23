package scenarios_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestScenario_CG_013_ResponseScopeWithSpace has a handler return an entry the
// client record holds and the wire form cannot carry as one scope.
//
// Spec: RFC 6749 §3.3 / §5.1.
func TestScenario_CG_013_ResponseScopeWithSpace(t *testing.T) {
	t.Parallel()

	events := scenariokit.NewAuditCapture()
	hash, err := op.HashClientSecret(cgClientSecret)
	if err != nil {
		t.Fatal(err)
	}
	handler := &recordingCustomGrant{
		name:     "urn:example:grant-type:scoped",
		response: op.CustomGrantResponse{AccessToken: "at", Scope: []string{"read", "a b"}},
	}
	p := testkit.NewProvider(t, testkit.WithOptions(op.WithCustomGrant(handler), op.WithAuditLogger(events.Logger())))
	p.RegisterClient(t, testkit.ClientFixture{
		ID: "cg-rp", SecretHash: hash, TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: []string{handler.name}, Scopes: []string{"read", "a b"},
	})
	status, body := postCustomGrant(t, p, url.Values{"grant_type": {handler.name}}, "cg-rp", cgClientSecret)
	if status != http.StatusInternalServerError || body["error"] != "server_error" || body["scope"] != nil {
		t.Errorf("answer = %d %v, want 500 server_error", status, body)
	}
	requireServerErrorEvent(t, events, "token", "custom_grant", "cg-rp", false)
}

// TestStoredScopeThatIsNoToken keeps a client registered with a scope name no
// option accepts working: it signs in and refreshes as it did.
func TestStoredScopeThatIsNoToken(t *testing.T) {
	t.Parallel()

	const redirectURI = "https://rp.test.invalid/cb"
	p := testkit.NewProvider(t)
	p.RegisterClient(t, testkit.ClientFixture{
		ID: "legacy", PublicClient: true, TokenEndpointAuthMethod: "none", RedirectURIs: []string{redirectURI},
		GrantTypes: []string{"authorization_code", "refresh_token"}, Scopes: []string{"openid", "日本"},
	})
	for _, scope := range []string{"openid", "openid 日本"} {
		pkce := scenariokit.NewPKCEPair("")
		flow := scenariokit.RunCodeFlow(t, p, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
			ClientID: "legacy", RedirectURI: redirectURI, Scope: scope, PKCE: pkce,
		})
		first := scenariokit.ExchangeCode(t, p, scenariokit.ExchangeCodeRequest{
			Code: flow.Code, RedirectURI: redirectURI, Verifier: pkce.Verifier, Extra: url.Values{"client_id": {"legacy"}},
		})
		if first.StatusCode != http.StatusOK || first.Scope != scope {
			t.Fatalf("scope %q: token = %d %v", scope, first.StatusCode, first.Raw)
		}
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}, "client_id": {"legacy"}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, p.Server.URL+"/oidc/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got := scenariokit.DecodeJSON(t, resp)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || got["scope"] != scope {
			t.Errorf("scope %q: refresh = %d %v", scope, resp.StatusCode, got)
		}
	}
}
