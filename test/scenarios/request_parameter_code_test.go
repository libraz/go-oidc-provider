package scenarios_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestRequestParameters_SameCodeOnEveryEndpoint: text no store could hold is
// invalid_request whichever parameter carries it and wherever it is sent, ahead
// of what the parameter's own rule would say.
func TestRequestParameters_SameCodeOnEveryEndpoint(t *testing.T) {
	t.Parallel()

	tk, authorize := newParameterCodeProvider(t)
	common := []string{"resource", "scope", "authorization_details"}
	atAuthorize := append([]string{
		"claims", "acr_values", "login_hint", "prompt", "nonce", "state", "ui_locales",
		"response_type", "response_mode", "code_challenge", "code_challenge_method", "dpop_jkt",
		"max_age", "id_token_hint", "grant_id", "grant_management_action",
	}, common...)
	for path, tc := range map[string]struct {
		form   url.Values
		params []string
	}{
		"/oidc/auth":                 {authorize, atAuthorize},
		"/oidc/par":                  {authorize, atAuthorize},
		"/oidc/token":                {url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}, common},
		"/oidc/device_authorization": {url.Values{"scope": {"openid"}}, common},
		"/oidc/bc-authorize": {
			url.Values{"scope": {"openid"}, "login_hint": {"alice"}},
			append([]string{"acr_values", "login_hint", "id_token_hint"}, common...),
		},
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			if status, code := postParameters(t, tk, path, tc.form, "", ""); code != "" {
				t.Fatalf("the plain request got %d %s", status, code)
			}
			for _, param := range tc.params {
				for _, value := range unstorableValues(param) {
					status, code := postParameters(t, tk, path, tc.form, param, value)
					if code != "invalid_request" || path != "/oidc/auth" && status != http.StatusBadRequest {
						t.Errorf("%s=%q: %d %s, want invalid_request", param, value, status, code)
					}
				}
			}
			if status, code := postParameters(t, tk, path, tc.form, "resource", "https://%ff.example/"); code != "invalid_target" {
				t.Errorf("resource with an undecodable host: %d %s, want invalid_target", status, code)
			}
		})
	}
}

func unstorableValues(param string) []string {
	switch param {
	case "claims":
		return []string{"{\"id_token\":{\"a\xff\":null}}", "{\"id_token\":{\"a\x00\":null}}", `{"id_token":{"a\u0000":null}}`, `{"id_token":{"a\ud800":null}}`}
	case "authorization_details":
		return []string{"[{\"type\":\"a\xff\"}]", "[{\"type\":\"a\x00\"}]", `[{"type":"a\u0000"}]`, `[{"type":"a\ud800"}]`}
	case "resource":
		return []string{"https://\xff.example/", "https://api.example/\x01"}
	default:
		return []string{"a\xff", "a\x01b"}
	}
}

func newParameterCodeProvider(t *testing.T) (*testkit.Provider, url.Values) {
	t.Helper()
	hash, err := op.HashClientSecret(rarSecret)
	if err != nil {
		t.Fatal(err)
	}
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithFeature(feature.PAR),
		op.WithGrants(grant.AuthorizationCode, grant.ClientCredentials),
		op.WithDeviceCodeGrant(op.DeviceCodeGrant{}),
		op.WithCIBAGrant(op.CIBAGrant{HintResolver: cibaHintResolver{}}),
		acceptAnyRARDetail(),
		op.WithGrantManagement(op.GrantManagement{Actions: []op.GrantManagementAction{op.GrantActionCreate, op.GrantActionQuery}}),
	))
	const callback = "https://rp.testkit.invalid/cb"
	tk.RegisterClient(t, testkit.ClientFixture{
		ID: "rp", SecretHash: hash, TokenEndpointAuthMethod: "client_secret_basic", RedirectURIs: []string{callback},
		Scopes: []string{"openid", "read"}, Resources: []string{"https://api.example/"},
		GrantTypes: []string{"authorization_code", "client_credentials", grant.DeviceCode.String(), cibaURNGrant},
	})
	p := scenariokit.AuthorizeParams{ClientID: "rp", RedirectURI: callback, Scope: "openid", PKCE: scenariokit.NewPKCEPair("")}
	return tk, p.Values()
}

// postParameters sends form with param set to value and returns the status and
// the error code, which /authorize sends to the client's redirect target.
func postParameters(t *testing.T, tk *testkit.Provider, path string, form url.Values, param, value string) (int, string) {
	t.Helper()
	sent := url.Values{}
	for name, values := range form {
		sent[name] = values
	}
	if param != "" {
		sent.Set(param, value)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, tk.Server.URL+path, strings.NewReader(sent.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if path != "/oidc/auth" {
		req.SetBasicAuth("rp", rarSecret)
	}
	client := tk.HTTPClient(nil)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if path != "/oidc/auth" {
		var answer struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(body, &answer); err != nil {
			t.Fatalf("%s: %d %.200s", path, resp.StatusCode, body)
		}
		return resp.StatusCode, answer.Error
	}
	location, err := resp.Location()
	switch {
	case err != nil:
		return resp.StatusCode, "no redirect"
	case param != "" && location.Host != "rp.testkit.invalid":
		return resp.StatusCode, "sent to " + location.Host
	}
	return resp.StatusCode, location.Query().Get("error")
}
