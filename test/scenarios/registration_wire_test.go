package scenarios_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// manage sends a client configuration request to target and returns the status
// and the decoded body.
func (f *dcrFixture) manage(t *testing.T, method, target, token string, body map[string]any) (int, map[string]any) {
	t.Helper()
	var payload io.Reader = http.NoBody
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		payload = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, payload)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s %s = %d %s", method, target, resp.StatusCode, raw)
		}
	}
	return resp.StatusCode, out
}

// registered registers a client and returns its id, its registration access
// token, the URI from the response and that URI with the id percent-encoded.
func (f *dcrFixture) registered(t *testing.T) (id, token, uri, encoded string) {
	t.Helper()
	id, _, token, body := f.register(t, nil)
	published, _ := body["registration_client_uri"].(string)
	uri = f.tk.Server.URL + strings.TrimPrefix(published, f.tk.Issuer)
	if published == "" || !strings.HasSuffix(uri, "/"+id) {
		t.Fatalf("registration_client_uri = %q for client %s", published, id)
	}
	var b strings.Builder
	for i := range len(id) {
		fmt.Fprintf(&b, "%%%02X", id[i])
	}
	return id, token, uri, strings.TrimSuffix(uri, id) + b.String()
}

func updateBody(id string) map[string]any {
	return map[string]any{"client_id": id, "redirect_uris": []string{"https://rp.test.invalid/moved"}}
}

// TestScenario_CIDU_02_NoQueryInTheClientURI reads the published URI.
//
// Spec: RFC 7592 §3.
func TestScenario_CIDU_02_NoQueryInTheClientURI(t *testing.T) {
	t.Parallel()
	f := newDCRFixture(t)
	_, _, uri, _ := f.registered(t)
	if u, err := url.Parse(uri); err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		t.Errorf("registration_client_uri = %q (%v), want no query and no fragment", uri, err)
	}
}

// TestScenario_CIDU_03_ReadsAnEncodedClientID sends GET with every character
// of the id percent-encoded.
//
// Spec: RFC 7592 §2.1.
func TestScenario_CIDU_03_ReadsAnEncodedClientID(t *testing.T) {
	t.Parallel()
	f := newDCRFixture(t)
	id, token, _, encoded := f.registered(t)
	if status, body := f.manage(t, http.MethodGet, encoded, token, nil); status != http.StatusOK || body["client_id"] != id {
		t.Errorf("GET = %d %v, want 200 for %s", status, body, id)
	}
}

// TestScenario_CIDU_04_UpdatesAnEncodedClientID sends PUT that way; the body
// must name the decoded id.
//
// Spec: RFC 7592 §2.2.
func TestScenario_CIDU_04_UpdatesAnEncodedClientID(t *testing.T) {
	t.Parallel()
	f := newDCRFixture(t)
	id, token, _, encoded := f.registered(t)
	if status, body := f.manage(t, http.MethodPut, encoded, token, updateBody("someone-else")); status != http.StatusBadRequest {
		t.Errorf("PUT with another client_id = %d %v, want 400", status, body)
	}
	if status, body := f.manage(t, http.MethodPut, encoded, token, updateBody(id)); status != http.StatusOK || body["client_id"] != id {
		t.Errorf("PUT = %d %v, want 200 for %s", status, body, id)
	}
}

// TestScenario_CIDU_05_DeletesAnEncodedClientID sends DELETE that way.
//
// Spec: RFC 7592 §2.3.
func TestScenario_CIDU_05_DeletesAnEncodedClientID(t *testing.T) {
	t.Parallel()
	f := newDCRFixture(t)
	_, token, uri, encoded := f.registered(t)
	if status, body := f.manage(t, http.MethodDelete, encoded, token, nil); status != http.StatusNoContent {
		t.Errorf("DELETE = %d %v, want 204", status, body)
	}
	if status, _ := f.manage(t, http.MethodGet, uri, token, nil); status != http.StatusUnauthorized {
		t.Errorf("GET after DELETE = %d, want 401", status)
	}
}

// TestScenario_CIDU_LC_01_PublishedURIServesTheLifecycle follows the URI from
// the registration response through read, update and delete.
//
// Spec: RFC 7591 §3 / RFC 7592 §2.
func TestScenario_CIDU_LC_01_PublishedURIServesTheLifecycle(t *testing.T) {
	t.Parallel()
	f := newDCRFixture(t)
	id, token, uri, _ := f.registered(t)
	if status, body := f.manage(t, http.MethodGet, uri, token, nil); status != http.StatusOK || body["client_id"] != id {
		t.Fatalf("GET = %d %v", status, body)
	}
	status, body := f.manage(t, http.MethodPut, uri, token, updateBody(id))
	if status != http.StatusOK || fmt.Sprint(body["redirect_uris"]) != "[https://rp.test.invalid/moved]" {
		t.Fatalf("PUT = %d %v", status, body)
	}
	if next, _ := body["registration_access_token"].(string); next != "" {
		token = next
	}
	if status, body := f.manage(t, http.MethodDelete, uri, token, nil); status != http.StatusNoContent {
		t.Errorf("DELETE = %d %v, want 204", status, body)
	}
}

// TestScenario_CIDU_LC_02_UpdateKeepsTheClientURI compares the URI of the
// registration with the one an update answers.
//
// Spec: RFC 7592 §3.
func TestScenario_CIDU_LC_02_UpdateKeepsTheClientURI(t *testing.T) {
	t.Parallel()
	f := newDCRFixture(t)
	id, token, uri, encoded := f.registered(t)
	status, body := f.manage(t, http.MethodPut, encoded, token, updateBody(id))
	published, _ := body["registration_client_uri"].(string)
	if want := f.tk.Issuer + strings.TrimPrefix(uri, f.tk.Server.URL); status != http.StatusOK || published != want {
		t.Errorf("PUT = %d with registration_client_uri %q, want %q", status, published, want)
	}
}

// TestScenario_DCR_IAT_01_TokenInTheBodyIsNotHonoured sends a valid initial
// access token as a member of the body.
//
// Spec: RFC 7591 §3 / RFC 6750 §2.1.
func TestScenario_DCR_IAT_01_TokenInTheBodyIsNotHonoured(t *testing.T) {
	t.Parallel()
	f := newDCRFixture(t)
	token := f.mintIAT(t)
	body := map[string]any{"redirect_uris": []string{"https://rp.test.invalid/cb"}, "access_token": token}
	resp := f.post(t, "", "", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("token in the body: %d, want 401", resp.StatusCode)
	}
	delete(body, "access_token")
	good := f.post(t, token, "", body)
	defer good.Body.Close()
	if good.StatusCode != http.StatusCreated {
		t.Errorf("the same token in the header: %d, want 201", good.StatusCode)
	}
}

// requireMetadataRefused registers each body and wants 400
// invalid_client_metadata.
func requireMetadataRefused(t *testing.T, bodies map[string]map[string]any) {
	t.Helper()
	f := newDCRFixture(t)
	for name, body := range bodies {
		body["redirect_uris"] = []string{"https://rp.test.invalid/cb"}
		resp := f.post(t, f.mintIAT(t), "", body)
		got := scenariokit.DecodeJSON(t, resp)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || got["error"] != "invalid_client_metadata" {
			t.Errorf("%s: %d %v, want 400 invalid_client_metadata", name, resp.StatusCode, got)
		}
	}
}

// TestScenario_DCR_VAL_04_ResponseTypeNeedsItsGrant registers response types
// whose grant type is missing.
//
// Spec: RFC 7591 §2.1.
func TestScenario_DCR_VAL_04_ResponseTypeNeedsItsGrant(t *testing.T) {
	t.Parallel()
	requireMetadataRefused(t, map[string]map[string]any{
		"code without authorization_code": {"grant_types": []string{"refresh_token"}, "response_types": []string{"code"}},
		"implicit":                        {"grant_types": []string{"implicit"}, "response_types": []string{"id_token"}},
	})
}

// TestScenario_DCR_VAL_09_EncryptionAlgOutsideTheAllowList registers an
// algorithm the OP does not encrypt with.
//
// Spec: OIDC Dynamic Client Registration §2.
func TestScenario_DCR_VAL_09_EncryptionAlgOutsideTheAllowList(t *testing.T) {
	t.Parallel()
	bodies := map[string]map[string]any{}
	for _, use := range []string{"id_token", "userinfo"} {
		bodies[use] = map[string]any{use + "_encrypted_response_alg": "RSA1_5", use + "_encrypted_response_enc": "A256GCM"}
	}
	requireMetadataRefused(t, bodies)
}

// TestScenario_DCR_SEC_07_SecretsStayOutOfTheLogs registers with the debug and
// the audit log open.
//
// Spec: OWASP ASVS V8.
func TestScenario_DCR_SEC_07_SecretsStayOutOfTheLogs(t *testing.T) {
	t.Parallel()
	var logged bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithDynamicRegistration(op.DynamicRegistration{}), op.WithLogger(logger), op.WithAuditLogger(logger),
	))
	f := &dcrFixture{tk: tk, endpoint: tk.Server.URL + "/oidc/register"}
	id, secret, token, _ := f.register(t, nil)
	if secret == "" || token == "" || !strings.Contains(logged.String(), id) {
		t.Fatalf("the log does not name the registered client %s, or a credential is missing", id)
	}
	for name, value := range map[string]string{"client_secret": secret, "registration_access_token": token} {
		if strings.Contains(logged.String(), value) {
			t.Errorf("the log holds the %s", name)
		}
	}
}
