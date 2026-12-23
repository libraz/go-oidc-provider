package scenarios_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"maps"
	"net/http"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestScenario_DCR_VAL_17_ClientLibraryDefaults registers what client libraries send
// unasked. A member the OP has no use for is left out of the response, and the
// response can be sent back as an update.
//
// Spec: RFC 7591 §3.2.1 / RFC 7592 §2.2.
func TestScenario_DCR_VAL_17_ClientLibraryDefaults(t *testing.T) {
	t.Parallel()

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer := map[string]any{
		"application_type": "web", "redirect_uris": []string{"https://rp.test.invalid/cb"},
		"response_types": []string{"code"}, "grant_types": []string{"authorization_code"},
		"response_modes": []string{"query", "form_post"}, "subject_type": "public",
		"id_token_signed_response_alg": "ES256", "userinfo_signed_response_alg": "ES256",
		"request_object_signing_alg": "RS256", "token_endpoint_auth_method": "client_secret_basic",
		"token_endpoint_auth_signing_alg": "RS256", "default_max_age": 86400,
		"jwks": josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{
			{Key: rsaKey.Public(), KeyID: "r", Use: "sig"}, {Key: ec.Public(), KeyID: "e", Use: "sig"},
		}},
	}
	refresher := map[string]any{
		"application_type": "native", "redirect_uris": []string{"http://127.0.0.1:3030/callback"},
		"response_types": []string{"code"}, "grant_types": []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_method": "none", "client_name": "desktop",
	}
	codeOnly := op.WithGrants(grant.AuthorizationCode)

	for name, tc := range map[string]struct {
		body      map[string]any
		opts      []op.Option
		requested bool // the response keeps request_object_signing_alg
		refresh   bool // the response keeps refresh_token
	}{
		"request object alg, JAR off":    {body: signer},
		"request object alg, JAR on":     {body: signer, opts: []op.Option{op.WithFeature(feature.JAR)}, requested: true},
		"refresh_token, OP has it":       {body: refresher, refresh: true},
		"refresh_token, OP without it":   {body: refresher, opts: []op.Option{codeOnly}},
		"request object alg, no refresh": {body: signer, opts: []op.Option{codeOnly}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := append([]op.Option{op.WithDynamicRegistration(op.DynamicRegistration{Open: true})}, tc.opts...)
			p := testkit.NewProvider(t, testkit.WithOptions(opts...))
			send := func(method, url, token string, body map[string]any) (int, map[string]any) {
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				req, err := http.NewRequestWithContext(t.Context(), method, url, bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				if token != "" {
					req.Header.Set("Authorization", "Bearer "+token)
				}
				resp, err := p.HTTPClient(nil).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				return resp.StatusCode, scenariokit.DecodeJSON(t, resp)
			}
			check := func(step string, got map[string]any) {
				if _, ok := got["request_object_signing_alg"]; ok != tc.requested {
					t.Errorf("%s: request_object_signing_alg in the response = %v, want %v", step, ok, tc.requested)
				}
				if alg, ok := got["token_endpoint_auth_signing_alg"]; ok {
					t.Errorf("%s: token_endpoint_auth_signing_alg = %v for a client that signs no assertion", step, alg)
				}
				refresh := false
				grants, _ := got["grant_types"].([]any)
				for _, g := range grants {
					refresh = refresh || g == "refresh_token"
				}
				if refresh != tc.refresh {
					t.Errorf("%s: grant_types = %v, want refresh_token = %v", step, grants, tc.refresh)
				}
			}

			status, created := send(http.MethodPost, p.Server.URL+"/oidc/register", "", tc.body)
			if status != http.StatusCreated {
				t.Fatalf("register: %d %v", status, created)
			}
			check("register", created)

			update := maps.Clone(created)
			token, _ := created["registration_access_token"].(string)
			clientID, _ := created["client_id"].(string)
			// RFC 7592 §2.2: an update carries none of these.
			for _, member := range []string{"registration_access_token", "registration_client_uri", "client_secret_expires_at", "client_id_issued_at"} {
				delete(update, member)
			}
			status, updated := send(http.MethodPut, p.Server.URL+"/oidc/register/"+clientID, token, update)
			if status != http.StatusOK {
				t.Fatalf("update with the response body: %d %v", status, updated)
			}
			check("update", updated)
		})
	}
}
