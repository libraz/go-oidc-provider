package registrationendpoint_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestStorageBounds_EveryRegistrationPath sends a client_name longer than the
// narrowest store column through each path that admits a client.
func TestStorageBounds_EveryRegistrationPath(t *testing.T) {
	t.Parallel()

	const redirect = "https://rp.example.com/cb"
	long := strings.Repeat("n", 256)
	meta := func(name string) map[string]any {
		return map[string]any{"redirect_uris": []string{redirect}, "client_name": name}
	}
	ctx := context.Background()
	f := newFixture(t, op.DynamicRegistration{})

	_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
	resp := f.post(t, meta(long), iat)
	defer resp.Body.Close()
	refused(t, "POST", resp)

	created := f.register(t, meta("short"))
	longer := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken,
		withClientID(meta(long), created.clientID))
	defer longer.Body.Close()
	refused(t, "PUT", longer)

	client, err := f.prov.Store.GetClient(ctx, created.clientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	client.ClientName = long
	if err := f.prov.Store.UpdateClient(ctx, client); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	kept := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken,
		withClientID(meta(long), created.clientID))
	defer kept.Body.Close()
	body := decodeBody(t, kept)
	if kept.StatusCode != http.StatusOK {
		t.Errorf("PUT with the stored name: status = %d, body = %v; want 200", kept.StatusCode, body)
	}

	const document = "https://rp.example.com/client"
	_, err = registrationendpoint.ValidateClientMetadataDocument(
		[]byte(`{"client_id":"`+document+`","redirect_uris":["`+redirect+`"],"client_name":"`+long+`"}`),
		document, registrationendpoint.MetadataDocumentOptions{},
	)
	if err == nil || !strings.Contains(err.Error(), "client_name") {
		t.Errorf("metadata document: error = %v, want one that names client_name", err)
	}

	err = registrationendpoint.ValidateStaticClient(store.Client{
		ID: "rp", RedirectURIs: []string{redirect}, GrantTypes: []string{"authorization_code"},
		ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: "none", ClientName: long,
	}, registrationendpoint.StaticClientValidationOptions{
		AllowedGrantTypes: []string{"authorization_code"}, AllowedResponseTypes: []string{"code"},
	})
	if err == nil || !strings.Contains(err.Error(), "client_name") {
		t.Errorf("static client: error = %v, want one that names client_name", err)
	}
}

// TestStorageBounds_UnusableClientName sends a client_name with a NUL
// character or a byte that is not UTF-8 through each path that admits a client.
// PostgreSQL stores neither.
func TestStorageBounds_UnusableClientName(t *testing.T) {
	t.Parallel()

	const redirect, document = "https://rp.example.com/cb", "https://rp.example.com/client"
	for name, raw := range map[string]string{"NUL": `"a\u0000b"`, "not UTF-8": "\"a\xffb\""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, op.DynamicRegistration{})
			_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
			created := f.register(t, map[string]any{"redirect_uris": []string{redirect}, "client_name": "short"})
			body := map[string]any{"redirect_uris": []string{redirect}, "client_name": json.RawMessage(raw)}
			post := f.post(t, body, iat)
			defer post.Body.Close()
			put := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken,
				withClientID(body, created.clientID))
			defer put.Body.Close()
			for method, resp := range map[string]*http.Response{"POST": post, "PUT": put} {
				if answer := decodeBody(t, resp); resp.StatusCode != http.StatusBadRequest {
					t.Errorf("%s: status = %d, body = %v; want 400", method, resp.StatusCode, answer)
				}
			}

			_, err := registrationendpoint.ValidateClientMetadataDocument(
				[]byte(`{"client_id":"`+document+`","redirect_uris":["`+redirect+`"],"client_name":`+raw+`}`),
				document, registrationendpoint.MetadataDocumentOptions{},
			)
			if err == nil {
				t.Error("metadata document: no error")
			}

			decoded := map[string]string{"NUL": "a\x00b", "not UTF-8": "a\xffb"}[name]
			err = registrationendpoint.ValidateStaticClient(store.Client{
				ID: "rp", RedirectURIs: []string{redirect}, GrantTypes: []string{"authorization_code"},
				ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: "none", ClientName: decoded,
			}, registrationendpoint.StaticClientValidationOptions{
				AllowedGrantTypes: []string{"authorization_code"}, AllowedResponseTypes: []string{"code"},
			})
			if err == nil || !strings.Contains(err.Error(), "client_name") {
				t.Errorf("static client: error = %v, want one that names client_name", err)
			}
		})
	}
}

func withClientID(m map[string]any, id string) map[string]any {
	m["client_id"] = id
	return m
}

func refused(t *testing.T, path string, resp *http.Response) {
	t.Helper()
	body := decodeBody(t, resp)
	desc, _ := body["error_description"].(string)
	if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_client_metadata" || !strings.HasPrefix(desc, "client_name ") {
		t.Errorf("%s: status = %d, body = %v; want 400 invalid_client_metadata naming client_name", path, resp.StatusCode, body)
	}
}
