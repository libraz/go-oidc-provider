package registrationendpoint_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestInlineJWKS_KeyWithoutPublicOperationIsRefused pins that every way to
// hand over an inline jwks refuses a key whose key_ops names only private-key
// operations, and names the member and the key. The usable key beside it
// would otherwise hide that the other one can never authenticate the client.
func TestInlineJWKS_KeyWithoutPublicOperationIsRefused(t *testing.T) {
	t.Parallel()
	const (
		ec       = `"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"`
		jwks     = `{"keys":[{` + ec + `,"kid":"usable","use":"sig"},{` + ec + `,"kid":"sign-only","key_ops":["sign"]}]}`
		redirect = "https://rp.test.invalid/callback"
	)
	requireNamed := func(t *testing.T, description string) {
		t.Helper()
		for _, want := range []string{"key_ops", "sign-only"} {
			if !strings.Contains(description, want) {
				t.Errorf("error %q does not name %q", description, want)
			}
		}
	}
	metadata := map[string]any{"redirect_uris": []string{redirect}, "jwks": json.RawMessage(jwks)}

	for _, method := range []string{http.MethodPost, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, op.DynamicRegistration{})
			var resp *http.Response
			if method == http.MethodPost {
				_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
				resp = f.post(t, metadata, iat)
			} else {
				created := f.register(t, minimalMetadata())
				resp = f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken, metadata)
			}
			defer resp.Body.Close()
			body := decodeBody(t, resp)
			if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_client_metadata" {
				t.Fatalf("status = %d, body = %v, want a 400 invalid_client_metadata", resp.StatusCode, body)
			}
			description, _ := body["error_description"].(string)
			requireNamed(t, description)
		})
	}

	t.Run("static client", func(t *testing.T) {
		t.Parallel()
		err := registrationendpoint.ValidateStaticClient(store.Client{
			ID: "static", RedirectURIs: []string{redirect},
			GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
			TokenEndpointAuthMethod: "private_key_jwt", JWKs: []byte(jwks),
			Source: store.ClientSourceStatic,
		}, registrationendpoint.StaticClientValidationOptions{
			AllowedGrantTypes:    []string{"authorization_code"},
			AllowedResponseTypes: []string{"code"},
		})
		if err == nil {
			t.Fatal("the seed was accepted")
		}
		requireNamed(t, err.Error())
	})

	t.Run("metadata document", func(t *testing.T) {
		t.Parallel()
		const documentURL = "https://app.example.com/client.json"
		raw, err := json.Marshal(map[string]any{
			"client_id": documentURL, "redirect_uris": []string{"http://127.0.0.1:3000/callback"},
			"token_endpoint_auth_method": "private_key_jwt", "jwks": json.RawMessage(jwks),
		})
		if err != nil {
			t.Fatalf("marshal the document: %v", err)
		}
		_, err = registrationendpoint.ValidateClientMetadataDocument(raw, documentURL, registrationendpoint.MetadataDocumentOptions{})
		if err == nil {
			t.Fatal("the document was accepted")
		}
		requireNamed(t, err.Error())
	})
}
