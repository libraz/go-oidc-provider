package registrationendpoint_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestRedirectURIHost_DirectionControl sends a redirect URI whose host reads
// as another one through each path that admits a client. An update that keeps
// the stored value passes.
func TestRedirectURIHost_DirectionControl(t *testing.T) {
	t.Parallel()

	const (
		code     = "invalid_redirect_uri"
		redirect = "https://rp.example.com/cb"
	)
	for name, bad := range map[string]string{
		"raw":     "https://ex\u202Eample.com/cb",
		"encoded": "https://ex%E2%80%AEample.com/cb",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			meta := func(uri string) map[string]any { return map[string]any{"redirect_uris": []string{uri}} }
			ctx := context.Background()
			f := newFixture(t, op.DynamicRegistration{})
			wantRefusal := func(path string, resp *http.Response) {
				t.Helper()
				if body := decodeBody(t, resp); resp.StatusCode != http.StatusBadRequest || body["error"] != code {
					t.Errorf("%s: status = %d, body = %v; want 400 %s", path, resp.StatusCode, body, code)
				}
			}

			_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
			posted := f.post(t, meta(bad), iat)
			defer func() { _ = posted.Body.Close() }()
			wantRefusal("POST", posted)

			created := f.register(t, meta(redirect))
			put := func() *http.Response {
				return f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken,
					withClientID(meta(bad), created.clientID))
			}
			updated := put()
			defer func() { _ = updated.Body.Close() }()
			wantRefusal("PUT", updated)

			client, err := f.prov.Store.GetClient(ctx, created.clientID)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			client.RedirectURIs = []string{bad}
			if err := f.prov.Store.UpdateClient(ctx, client); err != nil {
				t.Fatalf("UpdateClient: %v", err)
			}
			kept := put()
			defer func() { _ = kept.Body.Close() }()
			if kept.StatusCode != http.StatusOK {
				t.Errorf("PUT with the stored URI: status = %d, body = %v; want 200", kept.StatusCode, decodeBody(t, kept))
			}

			const document = "https://rp.example.com/client"
			_, err = registrationendpoint.ValidateClientMetadataDocument(
				[]byte(`{"client_id":"`+document+`","redirect_uris":["`+bad+`"]}`),
				document, registrationendpoint.MetadataDocumentOptions{},
			)
			var coded interface{ ErrorCode() string }
			if !errors.As(err, &coded) || coded.ErrorCode() != code {
				t.Errorf("metadata document: error = %v, want %s", err, code)
			}

			err = registrationendpoint.ValidateStaticClient(store.Client{
				ID: "rp", RedirectURIs: []string{bad}, GrantTypes: []string{"authorization_code"},
				ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: "none",
			}, registrationendpoint.StaticClientValidationOptions{
				AllowedGrantTypes: []string{"authorization_code"}, AllowedResponseTypes: []string{"code"},
			})
			var static *registrationendpoint.StaticClientValidationError
			if !errors.As(err, &static) || static.Code != code {
				t.Errorf("static client: error = %v, want %s", err, code)
			}
		})
	}
}
