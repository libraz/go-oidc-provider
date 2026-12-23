package registrationendpoint_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestInlineJWKS_SymmetricKeyHandedOverIsRefused pins that a registered or
// seeded key set with a secret in it is refused, although a usable key stands
// beside it.
func TestInlineJWKS_SymmetricKeyHandedOverIsRefused(t *testing.T) {
	t.Parallel()

	jwks := keySet(usableKey("usable"), `{"kty":"oct","kid":"shared","k":"c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0"}`)
	t.Run("POST", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, op.DynamicRegistration{})
		_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
		resp := f.post(t, map[string]any{"redirect_uris": []string{keyOpsRedirect}, "jwks": json.RawMessage(jwks)}, iat)
		defer resp.Body.Close()
		if body := decodeBody(t, resp); resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_client_metadata" {
			t.Fatalf("status = %d, body = %v, want a 400 invalid_client_metadata", resp.StatusCode, body)
		}
	})
	t.Run("static client", func(t *testing.T) {
		t.Parallel()
		err := registrationendpoint.ValidateStaticClient(store.Client{
			ID: "static", RedirectURIs: []string{keyOpsRedirect},
			GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
			TokenEndpointAuthMethod: op.AuthPrivateKeyJWT.String(), JWKs: []byte(jwks),
			Source: store.ClientSourceStatic,
		}, registrationendpoint.StaticClientValidationOptions{
			AllowedGrantTypes:    []string{"authorization_code"},
			AllowedResponseTypes: []string{"code"},
		})
		if err == nil {
			t.Fatal("the seed was accepted")
		}
	})
	t.Run("metadata document", func(t *testing.T) {
		t.Parallel()
		const documentURL = "https://app.example.com/client.json"
		raw, err := json.Marshal(map[string]any{
			"client_id": documentURL, "redirect_uris": []string{"http://127.0.0.1:3000/callback"},
			"token_endpoint_auth_method": op.AuthPrivateKeyJWT, "jwks": json.RawMessage(jwks),
		})
		if err != nil {
			t.Fatalf("marshal the document: %v", err)
		}
		if _, err := registrationendpoint.ValidateClientMetadataDocument(raw, documentURL, registrationendpoint.MetadataDocumentOptions{}); err != nil {
			t.Fatalf("the fetched document was refused: %v", err)
		}
	})
}
