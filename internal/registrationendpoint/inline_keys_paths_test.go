package registrationendpoint_test

import (
	"crypto/elliptic"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
)

// TestInlineJWKS_RegistrationAndUpdate sends key sets that must be refused
// through POST and PUT; a refused update leaves the stored set alone.
func TestInlineJWKS_RegistrationAndUpdate(t *testing.T) {
	t.Parallel()

	const symmetric = `{"kty":"oct","kid":"shared","k":"c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0"}`
	usable := usableKey("usable")
	private := marshalJWK(t, josev4.JSONWebKey{Key: newECKey(t, elliptic.P256()), KeyID: "k"})
	public := func(curve elliptic.Curve) string {
		return marshalJWK(t, josev4.JSONWebKey{Key: newECKey(t, curve).Public(), KeyID: "k"})
	}
	const notPublic, repeated, noUsableKey = "public asymmetric keys only", "names a member twice", "usable key for private_key_jwt"

	for name, tc := range map[string]struct{ jwks, want string }{
		"symmetric key":         {keySet(usable, symmetric), notPublic},
		"private key":           {keySet(usable, private), notPublic},
		"malformed private key": {keySet(usable, `{`+ecMembers+`,"kid":"k","d":"AA"}`), notPublic},
		"keys twice":            {`{"keys":[` + symmetric + `],"keys":[` + usable + `]}`, repeated},
		"member of a key twice": {keySet(strings.Replace(usable, `{`, `{"kid":"other",`, 1)), repeated},
		"P-384 alone":           {keySet(public(elliptic.P384())), noUsableKey},
		"P-521 alone":           {keySet(public(elliptic.P521())), noUsableKey},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, op.DynamicRegistration{})
			metadata := func(jwks string) map[string]any {
				return map[string]any{
					"redirect_uris": []string{keyOpsRedirect}, "token_endpoint_auth_method": op.AuthPrivateKeyJWT.String(),
					"jwks": json.RawMessage(jwks),
				}
			}
			requireRefused := func(method string, resp *http.Response) {
				t.Helper()
				body := decodeBody(t, resp)
				desc, _ := body["error_description"].(string)
				if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_client_metadata" || !strings.Contains(desc, tc.want) {
					t.Errorf("%s: status = %d, body = %v; want 400 invalid_client_metadata with %q", method, resp.StatusCode, body, tc.want)
				}
			}

			_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
			posted := f.post(t, metadata(tc.jwks), iat)
			defer posted.Body.Close()
			requireRefused(http.MethodPost, posted)

			// Another key than the sent sets hold: a set equal to the stored one passes.
			created := f.register(t, metadata(keySet(usableKey("stored"))))
			before, err := f.prov.Store.GetClient(t.Context(), created.clientID)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			updated := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken, metadata(tc.jwks))
			defer updated.Body.Close()
			requireRefused(http.MethodPut, updated)
			after, err := f.prov.Store.GetClient(t.Context(), created.clientID)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			if string(after.JWKs) != string(before.JWKs) {
				t.Errorf("stored jwks = %s after the refusal, want %s", after.JWKs, before.JWKs)
			}
		})
	}
}
