package scenarios_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestRequestParameters_RefuseControlCharactersAndInvalidUTF8: a parameter no
// store could hold is refused on every endpoint. As with
// any other invalid parameter, /authorize sends the refusal to the client, with
// the state unless the state is the malformed one.
func TestRequestParameters_RefuseControlCharactersAndInvalidUTF8(t *testing.T) {
	t.Parallel()

	const (
		clientID = "text-client"
		callback = "https://rp.testkit.invalid/callback"
	)
	hash, err := op.HashClientSecret(rarSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithFeature(feature.PAR), op.WithFeature(feature.Introspect), op.WithFeature(feature.Revoke),
		op.WithGrants(grant.AuthorizationCode, grant.RefreshToken, grant.ClientCredentials),
	))
	tk.RegisterClient(t, testkit.ClientFixture{
		ID: clientID, SecretHash: hash, RedirectURIs: []string{callback}, TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: []string{"authorization_code", "refresh_token", "client_credentials"},
	})

	authorize := url.Values{
		"client_id": {clientID}, "redirect_uri": {callback}, "response_type": {"code"}, "scope": {"openid"},
		"state": {"state-marker"}, "nonce": {"n"}, "code_challenge_method": {"S256"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
	}
	// A parameter with a rule of its own keeps that rule's code.
	ownCode := map[string]string{"scope": "invalid_scope", "response_mode": "unsupported_response_mode"}
	for name, tc := range map[string]struct {
		path          string
		form          url.Values
		status        int
		param, values string
	}{
		"authorize":           {"/oidc/auth", authorize, 0, "nonce", "text"},
		"authorize scope":     {"/oidc/auth", authorize, 0, "scope", "text"},
		"authorize claims":    {"/oidc/auth", authorize, 0, "claims", "json"},
		"par":                 {"/oidc/par", authorize, http.StatusCreated, "nonce", "text"},
		"par claims":          {"/oidc/par", authorize, http.StatusCreated, "claims", "json"},
		"token":               {"/oidc/token", url.Values{"grant_type": {"client_credentials"}}, http.StatusOK, "scope", "text"},
		"token, repeatable":   {"/oidc/token", url.Values{"grant_type": {"client_credentials"}}, http.StatusOK, "resource", "text"},
		"introspect":          {"/oidc/introspect", url.Values{"token": {"never-issued"}}, http.StatusOK, "token_type_hint", "text"},
		"revoke":              {"/oidc/revoke", url.Values{"token": {"never-issued"}}, http.StatusOK, "token_type_hint", "text"},
		"authorize state":     {"/oidc/auth", authorize, 0, "state", "text"},
		"response_mode":       {"/oidc/auth", authorize, 0, "response_mode", "text"},
		"authorize prompt":    {"/oidc/auth", authorize, 0, "prompt", "text"},
		"authorize ui_locale": {"/oidc/auth", authorize, 0, "ui_locales", "text"},
	} {
		send := func(t *testing.T, value string) (int, http.Header, string) {
			t.Helper()
			form := url.Values{}
			for k, v := range tc.form {
				form[k] = v
			}
			if value != "" {
				form.Set(tc.param, value)
			}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
				tk.Server.URL+tc.path, strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatalf("build request: %v", err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.path != "/oidc/auth" {
				req.SetBasicAuth(clientID, rarSecret)
			}
			client := tk.HTTPClient(nil)
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("POST %s: %v", tc.path, err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			return resp.StatusCode, resp.Header, string(body)
		}
		bad := map[string]string{
			"NUL": "a\x00b", "tab": "a\tb", "line feed": "a\n", "DEL": "a\x7f", "invalid UTF-8": "a\xff",
		}
		if tc.values == "json" {
			bad = map[string]string{
				"NUL in a value":              `{"id_token":{"acr":{"values":["a\u0000"]}}}`,
				"NUL in a name":               `{"id_token":{"a\u0000":null}}`,
				"control character in a name": `{"id_token":{"a\u0001":null}}`,
				"DEL in a name":               `{"userinfo":{"a\u007f":null}}`,
			}
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if status, _, body := send(t, ""); status == http.StatusBadRequest || tc.status != 0 && status != tc.status {
				t.Fatalf("the plain request got %d: %s", status, body)
			}
			if tc.values == "json" {
				if status, _, body := send(t, "{\r\n\t\"id_token\": {}\n}"); status == http.StatusBadRequest {
					t.Errorf("white space between JSON tokens refused: %s", body)
				}
			}
			for kind, value := range bad {
				status, header, body := send(t, value)
				if tc.path != "/oidc/auth" {
					if status != http.StatusBadRequest || !strings.Contains(body, "invalid_request") {
						t.Errorf("%s in %s: status = %d, body = %.200s; want 400 invalid_request", kind, tc.param, status, body)
					}
					continue
				}
				wantCode := "invalid_request"
				if code, ok := ownCode[tc.param]; ok {
					wantCode = code
				}
				wantState := "state-marker"
				if tc.param == "state" {
					wantState = ""
				}
				location, err := url.Parse(header.Get("Location"))
				if err != nil {
					t.Fatalf("Location: %v", err)
				}
				q := location.Query()
				if location.Host != "rp.testkit.invalid" || q.Get("error") != wantCode || q.Get("state") != wantState {
					t.Errorf("%s in %s: status = %d, location = %q; want %s sent to the client with state %q",
						kind, tc.param, status, location, wantCode, wantState)
				}
			}
		})
	}
}
