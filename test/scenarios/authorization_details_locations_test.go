package scenarios_test

// Catalog: test/scenarios/catalog/authorization_details.yaml (RAR-NNN)
// Spec: RFC 9396 §2.2 (locations), §9.1 and §9.2 (resource servers).

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

const (
	rarResA = "https://api.rar.example/a"
	rarResB = "https://api.rar.example/b"

	rarElemA    = `{"type":"payment_initiation","id":"a","locations":["` + rarResA + `"]}`
	rarElemB    = `{"type":"payment_initiation","id":"b","locations":["` + rarResB + `"]}`
	rarElemBoth = `{"type":"payment_initiation","id":"ab","locations":["` + rarResB + `","` + rarResA + `/"]}`
	rarElemAny  = `{"type":"payment_initiation","id":"any"}`

	rarLocated = `[` + rarElemA + `,` + rarElemB + `,` + rarElemBoth + `,` + rarElemAny + `]`
)

// rarLocatedProvider registers one client for both resources and "rs-a",
// which introspects on behalf of resource A only.
func rarLocatedProvider(t *testing.T, format store.AccessTokenFormat) *testkit.Provider {
	t.Helper()
	hash, err := op.HashClientSecret(rarSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithFeature(feature.Introspect),
		op.WithAccessTokenFormat(format),
		op.WithGrants(grant.AuthorizationCode, grant.RefreshToken, grant.ClientCredentials),
		op.WithProtectedResources(op.ProtectedResource{Resource: rarResA, IntrospectionClients: []string{"rs-a"}}),
		acceptAnyRARDetail(),
	))
	tk.RegisterClient(t, testkit.ClientFixture{
		ID:                      rarClientID,
		SecretHash:              hash,
		RedirectURIs:            []string{rarCallback},
		GrantTypes:              []string{"authorization_code", "refresh_token", "client_credentials"},
		Scopes:                  []string{"openid", "offline_access", "api"},
		Resources:               []string{rarResA, rarResB},
		TokenEndpointAuthMethod: "client_secret_basic",
	})
	tk.RegisterClient(t, testkit.ClientFixture{
		ID:                      "rs-a",
		SecretHash:              hash,
		GrantTypes:              []string{"client_credentials"},
		Scopes:                  []string{"api"},
		TokenEndpointAuthMethod: "client_secret_basic",
	})
	return tk
}

// rarIDs returns the "id" member of each element in a decoded
// authorization_details value.
func rarIDs(v any) []string {
	elems, _ := v.([]any)
	ids := make([]string, 0, len(elems))
	for _, el := range elems {
		m, _ := el.(map[string]any)
		id, _ := m["id"].(string)
		ids = append(ids, id)
	}
	return ids
}

func assertRARIDs(t *testing.T, where string, details any, want ...string) {
	t.Helper()
	if got := rarIDs(details); !slices.Equal(got, want) {
		t.Errorf("%s carries elements %v want %v", where, got, want)
	}
}

// assertRARDisclosure checks every surface the access token reaches: its own
// claims when it is a JWT, and introspection by each of clients.
func assertRARDisclosure(t *testing.T, tk *testkit.Provider, token string, format store.AccessTokenFormat, clients []string, want ...string) {
	t.Helper()
	if format == op.AccessTokenFormatJWT {
		assertRARIDs(t, "JWT access token", scenariokit.DecodeJWSClaims(t, token)["authorization_details"], want...)
	}
	for _, client := range clients {
		_, body := postIntrospect(t, tk, token, client, rarSecret)
		if body["active"] != true {
			t.Fatalf("introspection by %s: %v", client, body)
		}
		assertRARIDs(t, "introspection by "+client, body["authorization_details"], want...)
	}
}

// TestScenario_RAR_032_AccessTokenCarriesDetailsForItsAudience checks that an
// access token, and its introspection, disclose only the elements meant for
// the resource it is addressed to, that the token response reports the same
// elements, and that the refresh token keeps the full set.
//
// Spec: RFC 9396 §7 / §9.1 / §9.2.
func TestScenario_RAR_032_AccessTokenCarriesDetailsForItsAudience(t *testing.T) {
	t.Parallel()
	forA := []string{"a", "ab", "any"}
	all := []string{"a", "b", "ab", "any"}
	for name, format := range map[string]store.AccessTokenFormat{"opaque": op.AccessTokenFormatOpaque, "jwt": op.AccessTokenFormatJWT} {
		for _, tc := range []struct {
			name     string
			resource string
			readers  []string
			want     []string
		}{
			{"resource", rarResA, []string{"rs-a", rarClientID}, forA},
			// The token names the issuer, so there is no resource to filter for.
			{"no resource", "", []string{rarClientID}, all},
		} {
			extra := url.Values{"authorization_details": {rarLocated}}
			if tc.resource != "" {
				extra.Set("resource", tc.resource)
			}
			t.Run(name+"/code and refresh/"+tc.name, func(t *testing.T) {
				t.Parallel()
				tk := rarLocatedProvider(t, format)
				pkce := scenariokit.NewPKCEPair("")
				flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
					ClientID: rarClientID, RedirectURI: rarCallback, Scope: "openid offline_access", PKCE: pkce, Extra: extra,
				})
				tok := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
					Code: flow.Code, RedirectURI: rarCallback, Verifier: pkce.Verifier,
					ClientID: rarClientID, ClientSecret: rarSecret,
				})
				if tok.StatusCode != http.StatusOK {
					t.Fatalf("/token status=%d body=%v", tok.StatusCode, tok.Raw)
				}
				assertRARIDs(t, "token response", tok.Raw["authorization_details"], tc.want...)
				assertRARDisclosure(t, tk, tok.AccessToken, format, tc.readers, tc.want...)

				_, body := postIntrospect(t, tk, tok.RefreshToken, rarClientID, rarSecret)
				assertRARIDs(t, "refresh token introspection", body["authorization_details"], all...)

				refreshed := rarRefresh(t, tk, tok.RefreshToken)
				assertRARIDs(t, "refresh response", refreshed["authorization_details"], tc.want...)
				at, _ := refreshed["access_token"].(string)
				assertRARDisclosure(t, tk, at, format, tc.readers, tc.want...)
			})
			t.Run(name+"/client credentials/"+tc.name, func(t *testing.T) {
				t.Parallel()
				tk := rarLocatedProvider(t, format)
				form := url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}}
				for k, v := range extra {
					form[k] = v
				}
				status, body := sdTokenPost(t, tk, form, rarClientID, rarSecret)
				if status != http.StatusOK {
					t.Fatalf("/token status=%d body=%v", status, body)
				}
				assertRARIDs(t, "token response", body["authorization_details"], tc.want...)
				at, _ := body["access_token"].(string)
				assertRARDisclosure(t, tk, at, format, tc.readers, tc.want...)
			})
		}
	}
}

// TestScenario_RAR_033_FAPILocationsWithinRegisteredResources checks that a
// FAPI 2.0 deployment refuses an element located outside the client's
// registered resources at every endpoint that takes the parameter, and that
// a deployment without a profile leaves the member to the type's validator.
//
// Spec: RFC 9396 §2.2 / §5.
func TestScenario_RAR_033_FAPILocationsWithinRegisteredResources(t *testing.T) {
	t.Parallel()
	const (
		outside   = `[{"type":"payment_initiation","locations":["https://other.example"]}]`
		malformed = `[{"type":"payment_initiation","locations":"` + rarResA + `"}]`
	)
	grants := op.WithGrants(grant.AuthorizationCode, grant.RefreshToken, grant.ClientCredentials)
	fapi := []op.Option{op.WithProfile(profile.FAPI2Baseline), op.WithFeature(feature.DPoP), grants, acceptAnyRARDetail()}
	plain := []op.Option{op.WithFeature(feature.PAR), grants, acceptAnyRARDetail()}
	for _, tc := range []struct {
		name      string
		opts      []op.Option
		resources []string
		details   string
		refused   bool
	}{
		{"registered", fapi, []string{rarResA}, `[` + rarElemA + `]`, false},
		{"without locations", fapi, nil, `[` + rarElemAny + `]`, false},
		{"one of two outside", fapi, []string{rarResA}, `[` + rarElemBoth + `]`, true},
		{"outside", fapi, []string{rarResA}, outside, true},
		{"not an array", fapi, []string{rarResA}, malformed, true},
		{"no registered resources", fapi, nil, `[` + rarElemA + `]`, true},
		{"no profile", plain, []string{rarResA}, outside, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newPrivateKeyJWTFixture(t, tc.opts...)
			ctx := context.Background()
			client, err := f.tk.Store.Clients().GetClient(ctx, f.clientID)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			client.Resources = tc.resources
			client.GrantTypes = append(client.GrantTypes, "client_credentials")
			if err := f.tk.Store.UpdateClient(ctx, client); err != nil {
				t.Fatalf("UpdateClient: %v", err)
			}

			form := f.fapiHappyForm()
			form.Set("authorization_details", tc.details)
			resp := f.parPost(t, form)
			defer func() { _ = resp.Body.Close() }()
			body := scenariokit.DecodeJSON(t, resp)
			if got := body["error"] == "invalid_authorization_details"; got != tc.refused || (!tc.refused && resp.StatusCode != http.StatusCreated) {
				t.Errorf("/par status=%d body=%v, refused want %v", resp.StatusCode, body, tc.refused)
			}

			// No DPoP proof is sent, so an accepted element still ends in a
			// refusal under the profile, for a different reason.
			tokenForm := url.Values{
				"grant_type":            {"client_credentials"},
				"scope":                 {"profile"},
				"authorization_details": {tc.details},
				"client_assertion":      {f.clientAssertion(t)},
				"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.tk.Server.URL+"/oidc/token", strings.NewReader(tokenForm.Encode()))
			if err != nil {
				t.Fatalf("NewRequest /token: %v", err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			tokenResp, err := f.tk.HTTPClient(nil).Do(req)
			if err != nil {
				t.Fatalf("POST /token: %v", err)
			}
			defer func() { _ = tokenResp.Body.Close() }()
			body = scenariokit.DecodeJSON(t, tokenResp)
			if got := body["error"] == "invalid_authorization_details"; got != tc.refused || body["error"] == "unsupported_grant_type" {
				t.Errorf("/token status=%d body=%v, refused want %v", tokenResp.StatusCode, body, tc.refused)
			}
		})
	}
}

// TestTokenExchange_LeavesAuthorizationDetailsBehind pins that a token minted
// by token exchange, and the chain it roots, carry none of the subject
// token's authorization_details.
func TestTokenExchange_LeavesAuthorizationDetailsBehind(t *testing.T) {
	t.Parallel()
	env := newGLEnv(t, acceptAnyRARDetail())
	pkce := scenariokit.NewPKCEPair("")
	flow := scenariokit.RunCodeFlow(t, env.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: glCodeClient, RedirectURI: glCallback, Scope: "openid read", PKCE: pkce,
		Extra: url.Values{"authorization_details": {rarLocated}},
	})
	tok := scenariokit.ExchangeCode(t, env.tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: glCallback, Verifier: pkce.Verifier,
		ClientID: glCodeClient, ClientSecret: glSecret,
	})
	assertRARIDs(t, "subject token", scenariokit.DecodeJWSClaims(t, tok.AccessToken)["authorization_details"], "a", "b", "ab", "any")

	status, body := env.exchange(t, tok.AccessToken)
	if status != http.StatusOK {
		t.Fatalf("exchange status=%d body=%v", status, body)
	}
	rt, _ := body["refresh_token"].(string)
	refreshStatus, refreshed := sdRefresh(t, env.tk, rt, glCallerClient, glSecret)
	if refreshStatus != http.StatusOK {
		t.Fatalf("refresh status=%d body=%v", refreshStatus, refreshed)
	}
	for where, resp := range map[string]map[string]any{"exchange": body, "refresh": refreshed} {
		at, _ := resp["access_token"].(string)
		assertRARIDs(t, where+" response", resp["authorization_details"])
		assertRARIDs(t, where+" access token", scenariokit.DecodeJWSClaims(t, at)["authorization_details"])
		_, view := postIntrospect(t, env.tk, at, glCallerClient, glSecret)
		if view["active"] != true {
			t.Fatalf("introspection after %s: %v", where, view)
		}
		assertRARIDs(t, where+" introspection", view["authorization_details"])
	}
}
