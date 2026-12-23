//go:build apiverify

package apiverify

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// 04 serves plain OAuth 2.0 alongside OIDC. Both clients complete the code
// flow against one process: the OIDC client gets an id_token and its claims
// at /userinfo, the OAuth-only client an access token alone, which /userinfo
// answers with sub and nothing else.
func TestExample04OAuth2Only(t *testing.T) {
	const (
		base     = "http://127.0.0.1:8080"
		redirect = "http://localhost:5173/cb"
		secret   = "oauth2-only-demo-secret-rotate-me"
	)
	p := buildAndStart(t, "../../04-oauth2-only")
	defer p.kill()
	doc := waitDiscovery(t, p, base)

	for _, tc := range []struct {
		client, scope string
		wantIDToken   bool
		wantClaims    []string
	}{
		{"oidc-rp", "openid profile email", true, []string{"email", "name", "sub"}},
		{"oauth-cli", "api:read", false, []string{"sub"}},
	} {
		b := newBrowser(t, base)
		b.signIn(discoveryEndpointPath(t, doc, "authorization_endpoint")+"?"+authorizeParams(tc.client, redirect, tc.scope).Encode(),
			htmlSubmitter{}, exampleUser{username: "demo", password: "demo"})
		landed, err := url.Parse(b.finalURL)
		if err != nil {
			t.Fatalf("parse the final redirect %q: %v", b.finalURL, err)
		}

		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {landed.Query().Get("code")},
			"redirect_uri":  {redirect},
			"code_verifier": {pkceVerifier},
		}
		var tokens struct {
			AccessToken string `json:"access_token"`
			IDToken     string `json:"id_token"`
		}
		basic := &http.Request{Header: http.Header{}}
		basic.SetBasicAuth(tc.client, secret)
		getJSON(t, newBrowser(t, base), http.MethodPost, discoveryEndpointPath(t, doc, "token_endpoint"), form.Encode(),
			basic.Header.Get("Authorization"), &tokens)
		if tokens.AccessToken == "" || (tokens.IDToken != "") != tc.wantIDToken {
			t.Errorf("%s: access_token present = %v, id_token present = %v, want true, %v",
				tc.client, tokens.AccessToken != "", tokens.IDToken != "", tc.wantIDToken)
		}

		var claims map[string]any
		getJSON(t, newBrowser(t, base), http.MethodGet, discoveryEndpointPath(t, doc, "userinfo_endpoint"), "",
			"Bearer "+tokens.AccessToken, &claims)
		if got := slices.Sorted(maps.Keys(claims)); !slices.Equal(got, tc.wantClaims) {
			t.Errorf("%s: userinfo claims = %v, want %v", tc.client, got, tc.wantClaims)
		}
	}
}

// getJSON sends one request with the given Authorization header and decodes
// the 200 answer into out.
func getJSON(t *testing.T, b *browser, method, target, form, authorization string, out any) {
	t.Helper()
	contentType := ""
	if form != "" {
		contentType = "application/x-www-form-urlencoded"
	}
	status, _, body := b.do(method, target, contentType, form, map[string]string{"Authorization": authorization})
	if status != http.StatusOK {
		t.Fatalf("%s %s returned %d:\n%s", method, target, status, body)
	}
	if err := json.Unmarshal([]byte(body), out); err != nil {
		t.Fatalf("%s %s: decode %q: %v", method, target, body, err)
	}
}
