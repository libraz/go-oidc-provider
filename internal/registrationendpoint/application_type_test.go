package registrationendpoint_test

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/registrationendpoint"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

// unknownApplicationTypes holds words OIDC Dynamic Client Registration 1.0 §2
// does not define, among them ones a SQL column cannot hold.
var unknownApplicationTypes = map[string]string{
	"another word":   "service",
	"another case":   "Native",
	"space":          " web",
	"NUL":            "web\x00",
	"65 characters":  strings.Repeat("a", 65),
	"300 characters": strings.Repeat("a", 300),
}

func wantApplicationTypeRefused(t *testing.T, resp *http.Response) {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(raw), `"invalid_client_metadata"`) || !strings.Contains(string(raw), "application_type") {
		t.Errorf("status = %d body = %s, want 400 invalid_client_metadata naming application_type", resp.StatusCode, raw)
	}
}

// TestApplicationType_RefusesAnUnknownWord covers registration and an update
// that changes the member.
func TestApplicationType_RefusesAnUnknownWord(t *testing.T) {
	t.Parallel()

	for name, value := range unknownApplicationTypes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, op.DynamicRegistration{})
			body := minimalMetadata()
			created := f.register(t, body)
			body["application_type"] = value
			_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
			posted := f.post(t, body, iat)
			defer posted.Body.Close()
			wantApplicationTypeRefused(t, posted)
			updated := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken, body)
			defer updated.Body.Close()
			wantApplicationTypeRefused(t, updated)
			stored, err := f.prov.Store.GetClient(t.Context(), created.clientID)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			if stored.ApplicationType != "web" {
				t.Errorf("stored application_type = %q after the refusal, want web", stored.ApplicationType)
			}
		})
	}
}

// TestApplicationType_StoredUnknownWordStaysUpdatable sends a stored unknown
// word back: it passes and is held to the rules of a web client.
func TestApplicationType_StoredUnknownWordStaysUpdatable(t *testing.T) {
	t.Parallel()

	f := newFixture(t, op.DynamicRegistration{})
	created := f.register(t, minimalMetadata())
	stored, err := f.prov.Store.GetClient(t.Context(), created.clientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	stored.ApplicationType = "service"
	if err := f.prov.Store.UpdateClient(t.Context(), stored); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	put := func(rat, uri, appType string) *http.Response {
		return f.manage(t, http.MethodPut, created.registrationClientURI, rat, map[string]any{
			"redirect_uris": []string{uri}, "application_type": appType,
		})
	}

	const webURI = "https://rp.test.invalid/callback"
	resp := put(created.registrationAccessToken, webURI, "service")
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("unchanged value: status = %d body = %s", resp.StatusCode, raw)
	}
	got := decodeBody(t, resp)
	_ = resp.Body.Close()
	if got["application_type"] != "service" {
		t.Errorf("application_type = %v, want the stored word", got["application_type"])
	}
	rat := ratFromBody(t, got)

	changed := put(rat, webURI, "kiosk")
	defer changed.Body.Close()
	wantApplicationTypeRefused(t, changed)
	native := put(rat, "com.example.app:/callback", "service")
	defer native.Body.Close()
	if native.StatusCode != http.StatusBadRequest {
		t.Errorf("custom scheme under the stored word: status = %d, want 400 as for web", native.StatusCode)
	}
}

// TestApplicationType_StoredNativeInAnotherCase sends a stored "Native" back
// with the custom-scheme redirect URI such a client has: /authorize serves it
// as native, so the update must pass.
func TestApplicationType_StoredNativeInAnotherCase(t *testing.T) {
	t.Parallel()

	f := newFixture(t, op.DynamicRegistration{})
	created := f.register(t, minimalMetadata())
	stored, err := f.prov.Store.GetClient(t.Context(), created.clientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	stored.ApplicationType = "Native"
	stored.RedirectURIs = []string{"com.example.app:/callback"}
	if err := f.prov.Store.UpdateClient(t.Context(), stored); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	resp := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken, map[string]any{
		"redirect_uris": stored.RedirectURIs, "application_type": "Native",
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Errorf("status = %d body = %s, want 200", resp.StatusCode, raw)
	}
}

// TestApplicationType_SeedsAndDocuments covers the clients that do not pass
// through /register.
func TestApplicationType_SeedsAndDocuments(t *testing.T) {
	t.Parallel()

	const url = "https://app.example.com/client.json"
	seedErr := func(appType, grant string, uris ...string) error {
		return registrationendpoint.ValidateStaticClient(store.Client{
			ID: "seed", ApplicationType: appType, RedirectURIs: uris, GrantTypes: []string{grant},
			ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: "client_secret_basic", Source: store.ClientSourceStatic,
		}, registrationendpoint.StaticClientValidationOptions{
			AllowedGrantTypes: []string{grant}, AllowedResponseTypes: []string{"code"},
		})
	}
	check := func(appType string) map[string]error {
		doc := fmt.Sprintf(`{"client_id":%q,"redirect_uris":["https://app.example.com/cb"],"application_type":%q}`, url, appType)
		_, docErr := registrationendpoint.ValidateClientMetadataDocument([]byte(doc), url, registrationendpoint.MetadataDocumentOptions{})
		return map[string]error{
			"metadata document":     docErr,
			"seed":                  seedErr(appType, "authorization_code", "https://app.example.com/cb"),
			"seed without redirect": seedErr(appType, "client_credentials"),
		}
	}
	for _, known := range []string{"", "web", "native"} {
		for path, err := range check(known) {
			if err != nil {
				t.Errorf("%s refused application_type %q: %v", path, known, err)
			}
		}
	}
	for _, unknown := range []string{"service", "Native"} {
		for path, err := range check(unknown) {
			if err == nil || !strings.Contains(err.Error(), "application_type") {
				t.Errorf("%s with application_type %q: err = %v, want a refusal naming the member", path, unknown, err)
			}
		}
	}
}
