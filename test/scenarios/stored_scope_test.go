package scenarios_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestStoredScopeAtTheTokenEndpoint keeps a scope name no option accepts
// usable where the client record holds it, whether the request names it or
// leaves scope out.
func TestStoredScopeAtTheTokenEndpoint(t *testing.T) {
	t.Parallel()

	const name = "日本"
	exchange := func(t *testing.T, form url.Values) (int, map[string]any) {
		t.Helper()
		p := newTXProvider(t, txAllowAllPolicy{})
		caller, err := p.tk.Store.GetClient(t.Context(), p.caller.ID)
		if err != nil {
			t.Fatal(err)
		}
		caller.Scopes = []string{name}
		if err := p.tk.Store.UpdateClient(t.Context(), caller); err != nil {
			t.Fatal(err)
		}
		claims := p.defaultSubjectClaims("stored-scope")
		claims.Scope = []string{name}
		form.Set("subject_token", p.mintSubjectToken(t, claims))
		form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:access_token")
		return p.postTokenExchange(t, form)
	}
	credentials := func(t *testing.T, form url.Values) (int, map[string]any) {
		t.Helper()
		hash, err := op.HashClientSecret(cgClientSecret)
		if err != nil {
			t.Fatal(err)
		}
		p := testkit.NewProvider(t, testkit.WithOptions(scenariokit.WithClientCredentials()))
		p.RegisterClient(t, testkit.ClientFixture{
			ID: "cc-rp", SecretHash: hash, TokenEndpointAuthMethod: "client_secret_basic",
			GrantTypes: []string{"client_credentials"}, Scopes: []string{name},
		})
		form.Set("grant_type", "client_credentials")
		return postCustomGrant(t, p, form, "cc-rp", cgClientSecret)
	}
	for grant, post := range map[string]func(*testing.T, url.Values) (int, map[string]any){
		"token exchange": exchange, "client credentials": credentials,
	} {
		for label, form := range map[string]url.Values{"scope left out": {}, "scope named": {"scope": {name}}} {
			t.Run(grant+"/"+label, func(t *testing.T) {
				t.Parallel()
				if status, body := post(t, form); status != http.StatusOK || body["scope"] != name {
					t.Errorf("answer = %d %v, want 200 with scope %q", status, body, name)
				}
			})
		}
	}
}
