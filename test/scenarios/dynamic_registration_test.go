package scenarios_test

// Catalog: test/scenarios/catalog/dynamic_registration.yaml (DCR-NNN)
// Spec:
//   - RFC 7591 — OAuth 2.0 Dynamic Client Registration Protocol
//   - OpenID Connect Dynamic Client Registration 1.0
//   - RFC 6749 §2 — Client Types
//   - RFC 8414 §2 — Authorization Server Metadata (registration_endpoint)

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	opaudit "github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// dcrFixture bundles a [testkit.Provider] with Dynamic Client
// Registration enabled. Tests obtain a fresh fixture, mint an Initial
// Access Token via the public op.Provider API, and POST /oidc/register
// to drive the wire surface end to end.
type dcrFixture struct {
	tk       *testkit.Provider
	endpoint string
}

func newDCRFixture(t *testing.T) *dcrFixture {
	t.Helper()
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithDynamicRegistration(op.DynamicRegistration{}),
	))
	return &dcrFixture{
		tk:       tk,
		endpoint: tk.Server.URL + "/oidc/register",
	}
}

// mintIAT issues a fresh Initial Access Token via the public op API.
func (f *dcrFixture) mintIAT(t *testing.T) string {
	t.Helper()
	issued, err := f.tk.OP.IssueInitialAccessToken(context.Background(), op.InitialAccessTokenSpec{})
	if err != nil {
		t.Fatalf("IssueInitialAccessToken: %v", err)
	}
	return issued.Value
}

// post sends a POST /register with the given JSON body and bearer
// (empty bearer omits the Authorization header). contentType="" sends
// the canonical "application/json".
func (f *dcrFixture) post(t *testing.T, bearer, contentType string, body any) *http.Response {
	t.Helper()
	var reader io.Reader = http.NoBody
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, f.endpoint, reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if contentType == "" {
		contentType = "application/json"
	}
	req.Header.Set("Content-Type", contentType)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", f.endpoint, err)
	}
	return resp
}

// register is the happy-path POST /register helper used by tests that
// only care about the resulting client and don't need to inspect
// failure paths. It mints a fresh IAT and fails the test if the
// response status is not 201.
func (f *dcrFixture) register(t *testing.T, body map[string]any) (clientID, clientSecret, rat string, decoded map[string]any) {
	t.Helper()
	if body == nil {
		body = map[string]any{
			"redirect_uris": []string{"https://rp.test.invalid/cb"},
		}
	}
	resp := f.post(t, f.mintIAT(t), "", body)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST /register: status=%d want 201 body=%s", resp.StatusCode, raw)
	}
	got := scenariokit.DecodeJSON(t, resp)
	cid, _ := got["client_id"].(string)
	cs, _ := got["client_secret"].(string)
	rt, _ := got["registration_access_token"].(string)
	if cid == "" {
		t.Fatalf("response missing client_id: %+v", got)
	}
	return cid, cs, rt, got
}

// TestScenario_DCR_EP_01_CreatedWithMetadataAndNoStore verifies that a
// successful POST /register returns 201 Created with the registered
// metadata as a JSON body and Cache-Control: no-store.
//
// Spec: RFC 7591 §3.2.
func TestScenario_DCR_EP_01_CreatedWithMetadataAndNoStore(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	resp := f.post(t, f.mintIAT(t), "", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
		"client_name":   "Created Client",
	})
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 201 body=%s", resp.StatusCode, raw)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control=%q want no-store", got)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("Content-Type=%q want application/json", got)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["client_name"].(string); got != "Created Client" {
		t.Errorf("client_name=%q want %q", got, "Created Client")
	}
	if cid, _ := body["client_id"].(string); cid == "" {
		t.Errorf("client_id missing from response: %+v", body)
	}
}

// TestScenario_DCR_EP_02_OnlyJSONContentTypeAccepted confirms that
// only application/json is accepted as the request Content-Type;
// application/x-www-form-urlencoded is rejected with 400 invalid_request.
//
// Spec: RFC 7591 §2.
func TestScenario_DCR_EP_02_OnlyJSONContentTypeAccepted(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	resp := f.post(t, f.mintIAT(t), "application/x-www-form-urlencoded", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_request" {
		t.Errorf("error=%q want invalid_request", got)
	}
}

// TestScenario_DCR_EP_03_RedirectURIsMandatory confirms that POST
// /register without redirect_uris is rejected with 400
// invalid_redirect_uri.
//
// Spec: OpenID Connect Dynamic Client Registration 1.0 §2.
func TestScenario_DCR_EP_03_RedirectURIsMandatory(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	resp := f.post(t, f.mintIAT(t), "", map[string]any{
		"client_name": "no-redirects",
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_redirect_uri" {
		t.Errorf("error=%q want invalid_redirect_uri", got)
	}
}

// TestScenario_DCR_EP_04_InvalidEnumRejectedAsClientMetadata verifies
// that an unknown grant_type is rejected with 400 invalid_client_metadata
// and an error_description naming the offending field.
//
// Spec: RFC 7591 §3.2.2.
func TestScenario_DCR_EP_04_InvalidEnumRejectedAsClientMetadata(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	resp := f.post(t, f.mintIAT(t), "", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
		"grant_types":   []string{"impossible_grant"},
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_client_metadata" {
		t.Errorf("error=%q want invalid_client_metadata", got)
	}
	if desc, _ := body["error_description"].(string); !strings.Contains(desc, "grant_type") {
		t.Errorf("error_description=%q does not name the offending field", desc)
	}
}

// TestScenario_DCR_EP_05_AdapterUpsertCalledOnce confirms that a
// single successful POST /register results in exactly one client row
// in the OP's store. The store's GetClient lookup against the freshly
// minted client_id MUST succeed and the row MUST carry
// store.ClientSourceDynamic so a subsequent caller can distinguish it
// from a static seed.
//
// Spec: RFC 7591.
func TestScenario_DCR_EP_05_AdapterUpsertCalledOnce(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	cid, _, _, _ := f.register(t, nil)

	got, err := f.tk.Store.GetClient(context.Background(), cid)
	if err != nil {
		t.Fatalf("GetClient(%q): %v", cid, err)
	}
	if got.ID != cid {
		t.Errorf("Store.GetClient.ID=%q want %q", got.ID, cid)
	}
	if got.Source != store.ClientSourceDynamic {
		t.Errorf("Store.GetClient.Source=%v want %v", got.Source, store.ClientSourceDynamic)
	}
}

// TestScenario_DCR_EP_06_RegistrationCreateAuditEmitted confirms that a
// successful POST /register emits exactly one dcr.client.registered
// audit event carrying the freshly minted client_id. The audit chain
// is the single observability seam for DCR success on v1.0.
//
// Spec: OP audit (opaudit.DCRClientRegistered).
func TestScenario_DCR_EP_06_RegistrationCreateAuditEmitted(t *testing.T) {
	t.Parallel()

	audit := scenariokit.NewAuditCapture()
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithDynamicRegistration(op.DynamicRegistration{}),
		op.WithAuditLogger(audit.Logger()),
	))
	endpoint := tk.Server.URL + "/oidc/register"
	issued, err := tk.OP.IssueInitialAccessToken(context.Background(), op.InitialAccessTokenSpec{})
	if err != nil {
		t.Fatalf("IssueInitialAccessToken: %v", err)
	}
	body, _ := json.Marshal(map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+issued.Value)
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 201 body=%s", resp.StatusCode, raw)
	}
	got := audit.EventsByName(string(opaudit.DCRClientRegistered))
	if len(got) != 1 {
		t.Fatalf("dcr.client.registered emitted %d times, want 1; all events=%v",
			len(got), audit.Events())
	}
}

// TestScenario_DCR_DEF_01_ApplicationTypeDefaultsWeb confirms that the
// OP defaults application_type to "web" when omitted, and the value is
// echoed back in the registration response.
//
// Spec: OpenID Connect Dynamic Client Registration 1.0 §2.
func TestScenario_DCR_DEF_01_ApplicationTypeDefaultsWeb(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	_, _, _, body := f.register(t, map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	if got, _ := body["application_type"].(string); got != "web" {
		t.Errorf("application_type=%q want web", got)
	}
}

// TestScenario_DCR_DEF_02_IDTokenAlgDefaultsRS256 confirms that an OP
// issuing RS256 defaults an omitted id_token_signed_response_alg to RS256
// and refuses ES256. The ES256 OP defaults to ES256 and refuses RS256.
//
// Spec: OpenID Connect Dynamic Client Registration 1.0 §2.
func TestScenario_DCR_DEF_02_IDTokenAlgDefaultsRS256(t *testing.T) {
	t.Parallel()
	sigAlgAssertDCRDefault(t, op.AlgRS256, op.AlgES256)
	t.Run("ES256 OP", func(t *testing.T) {
		t.Parallel()
		sigAlgAssertDCRDefault(t, op.AlgES256, op.AlgRS256)
	})
}

// TestScenario_DCR_DEF_03_AuthMethodDefaultsBasic confirms that the OP
// defaults token_endpoint_auth_method to "client_secret_basic" when
// the request omits it.
//
// Spec: OpenID Connect Dynamic Client Registration 1.0 §2.
func TestScenario_DCR_DEF_03_AuthMethodDefaultsBasic(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	_, _, _, body := f.register(t, map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	if got, _ := body["token_endpoint_auth_method"].(string); got != "client_secret_basic" {
		t.Errorf("token_endpoint_auth_method=%q want client_secret_basic", got)
	}
}

// TestScenario_DCR_DEF_04_RequireAuthTimeDefaultsFalse confirms that
// when the client omits require_auth_time, the OP defaults it to false
// (and Go's omitempty serialisation drops the false value from the
// response). The persisted client record exposes the same default via
// store.Client.RequireAuthTime so downstream consumers see a
// deterministic value.
//
// Spec: OpenID Connect Dynamic Client Registration 1.0 §2.
func TestScenario_DCR_DEF_04_RequireAuthTimeDefaultsFalse(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	cid, _, _, body := f.register(t, map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	if got, present := body["require_auth_time"]; present {
		if b, _ := got.(bool); b {
			t.Errorf("require_auth_time=%v want false", got)
		}
	}
	persisted, err := f.tk.Store.GetClient(context.Background(), cid)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if persisted.RequireAuthTime {
		t.Errorf("Store.RequireAuthTime=true want false (default)")
	}
}

// TestScenario_DCR_DEF_05_GrantTypesDefaultAuthCode confirms that
// grant_types defaults to ["authorization_code"] when omitted, even
// when the allow-list is wider (the allow-list is a ceiling).
//
// Spec: OpenID Connect Dynamic Client Registration 1.0 §2.
func TestScenario_DCR_DEF_05_GrantTypesDefaultAuthCode(t *testing.T) {
	t.Parallel()

	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithDynamicRegistration(op.DynamicRegistration{
			AllowedGrantTypes: []string{"authorization_code", "refresh_token"},
		}),
	))
	endpoint := tk.Server.URL + "/oidc/register"
	issued, err := tk.OP.IssueInitialAccessToken(context.Background(), op.InitialAccessTokenSpec{})
	if err != nil {
		t.Fatalf("IssueInitialAccessToken: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+issued.Value)
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 201 body=%s", resp.StatusCode, body)
	}
	body := scenariokit.DecodeJSON(t, resp)
	got, _ := body["grant_types"].([]any)
	if len(got) != 1 {
		t.Fatalf("grant_types=%v want one element", got)
	}
	if s, _ := got[0].(string); s != "authorization_code" {
		t.Errorf("grant_types[0]=%q want authorization_code", s)
	}
}

// TestScenario_DCR_DEF_06_ResponseTypesDefaultCode confirms that
// response_types defaults to ["code"] when omitted.
//
// Spec: OpenID Connect Dynamic Client Registration 1.0 §2.
func TestScenario_DCR_DEF_06_ResponseTypesDefaultCode(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	_, _, _, body := f.register(t, map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	got, _ := body["response_types"].([]any)
	if len(got) != 1 {
		t.Fatalf("response_types=%v want one element", got)
	}
	if s, _ := got[0].(string); s != "code" {
		t.Errorf("response_types[0]=%q want code", s)
	}
}

// TestScenario_DCR_DEF_07_ClientIDGeneratedUnique confirms that the OP
// mints a fresh client_id for each registration; two consecutive
// registrations under the same configuration MUST yield distinct ids.
//
// Spec: RFC 7591 §3.
func TestScenario_DCR_DEF_07_ClientIDGeneratedUnique(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	cid1, _, _, _ := f.register(t, nil)
	cid2, _, _, _ := f.register(t, nil)
	if cid1 == cid2 {
		t.Errorf("two registrations returned the same client_id %q", cid1)
	}
	if cid1 == "" || cid2 == "" {
		t.Errorf("empty client_id: %q %q", cid1, cid2)
	}
}

// TestScenario_DCR_DEF_08_SecretExpiresAtZeroIsNever confirms that the
// registration response sets client_secret_expires_at: 0 to indicate
// the secret never expires.
//
// Spec: RFC 7591 §3.2.1.
func TestScenario_DCR_DEF_08_SecretExpiresAtZeroIsNever(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	_, _, _, body := f.register(t, map[string]any{
		"redirect_uris":              []string{"https://rp.test.invalid/cb"},
		"token_endpoint_auth_method": "client_secret_basic",
	})
	exp, present := body["client_secret_expires_at"]
	if !present {
		t.Fatalf("client_secret_expires_at missing from response: %+v", body)
	}
	if v, _ := exp.(float64); v != 0 {
		t.Errorf("client_secret_expires_at=%v want 0", exp)
	}
}

// TestScenario_DCR_DEF_09_ClientIDIssuedAtIsEpoch confirms that the
// registration response carries client_id_issued_at as a Unix epoch
// timestamp (seconds since 1970-01-01 UTC). The value MUST be close
// to the OP clock's "now" — we assert it lands within a generous
// 60-second window of the test's wall-clock to absorb CI scheduling
// jitter.
//
// Spec: RFC 7591 §3.2.1.
func TestScenario_DCR_DEF_09_ClientIDIssuedAtIsEpoch(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	before := time.Now().Unix()
	_, _, _, body := f.register(t, nil)
	after := time.Now().Unix()

	raw, present := body["client_id_issued_at"]
	if !present {
		t.Fatalf("client_id_issued_at missing from response: %+v", body)
	}
	v, ok := raw.(float64)
	if !ok {
		t.Fatalf("client_id_issued_at=%v (%T) want JSON number", raw, raw)
	}
	got := int64(v)
	// Allow 60s of slack on either side to absorb test-runner clock skew.
	if got < before-60 || got > after+60 {
		t.Errorf("client_id_issued_at=%d outside [%d, %d] +/- 60s", got, before, after)
	}
}

// TestScenario_DCR_SEC_01_NoSecretWhenAuthMethodNone confirms that with
// token_endpoint_auth_method=none the OP does NOT issue a client_secret
// and the field is absent from the response body.
//
// Spec: OpenID Connect Dynamic Client Registration 1.0 §2.
func TestScenario_DCR_SEC_01_NoSecretWhenAuthMethodNone(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	_, secret, _, body := f.register(t, map[string]any{
		"redirect_uris":              []string{"https://rp.test.invalid/cb"},
		"token_endpoint_auth_method": "none",
	})
	if secret != "" {
		t.Errorf("client_secret=%q want empty for public client", secret)
	}
	if _, present := body["client_secret"]; present {
		t.Errorf("client_secret field MUST be omitted when auth_method=none, got body=%+v", body)
	}
}

// TestScenario_DCR_SEC_02_BodySecretIgnoredWhenNotIssued confirms that
// even if the client supplies client_secret / client_secret_expires_at
// in the request body for a public client, the OP ignores them and
// does not persist them.
//
// Spec: RFC 7591 §2.
func TestScenario_DCR_SEC_02_BodySecretIgnoredWhenNotIssued(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	cid, secret, _, body := f.register(t, map[string]any{
		"redirect_uris":              []string{"https://rp.test.invalid/cb"},
		"token_endpoint_auth_method": "none",
		"client_secret":              "smuggled-secret",
		"client_secret_expires_at":   1,
	})
	if secret != "" {
		t.Errorf("client_secret=%q want empty (smuggled value MUST be ignored)", secret)
	}
	if _, present := body["client_secret"]; present {
		t.Errorf("client_secret MUST NOT appear in response: %+v", body)
	}
	persisted, err := f.tk.Store.GetClient(context.Background(), cid)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if persisted.SecretHash != "" {
		t.Errorf("persisted SecretHash=%q want empty for public client", persisted.SecretHash)
	}
}

func TestScenario_DCR_SEC_03_HSIDTokenAlgForcesSecret(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-SEC-03 (see catalog out_of_scope_reason)")
}

func TestScenario_DCR_SEC_04_HSUserInfoOrRequestObjectForcesSecret(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-SEC-04 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_SEC_05_SecretBasedAuthMethodIssuesSecret confirms
// that for token_endpoint_auth_method values that consume a server-
// issued secret (client_secret_basic, client_secret_post) the OP mints
// a client_secret and includes it in the response. (v1.0 does not
// implement client_secret_jwt; see DCR-SEC-05 catalog text.)
//
// Spec: OpenID Connect Dynamic Client Registration 1.0 §2.
func TestScenario_DCR_SEC_05_SecretBasedAuthMethodIssuesSecret(t *testing.T) {
	t.Parallel()

	for _, method := range []string{"client_secret_basic", "client_secret_post"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			f := newDCRFixture(t)
			_, secret, _, body := f.register(t, map[string]any{
				"redirect_uris":              []string{"https://rp.test.invalid/cb"},
				"token_endpoint_auth_method": method,
			})
			if secret == "" {
				t.Errorf("client_secret missing from response for %s: %+v", method, body)
			}
		})
	}
}

// TestScenario_DCR_SEC_06_SecretEntropyAtLeast256Bits confirms that the
// generated client_secret carries at least 256 bits of entropy. v1.0
// emits the secret as base64url-encoded random bytes; 256 bits = 32
// bytes, which encodes to ≥ 43 base64url characters.
//
// Spec: NIST SP 800-63B / OWASP.
func TestScenario_DCR_SEC_06_SecretEntropyAtLeast256Bits(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	_, secret, _, _ := f.register(t, map[string]any{
		"redirect_uris":              []string{"https://rp.test.invalid/cb"},
		"token_endpoint_auth_method": "client_secret_basic",
	})
	if secret == "" {
		t.Fatal("client_secret missing")
	}
	// base64url decode (no padding) and assert the underlying bytes
	// are at least 32 (256 bits). The library uses
	// base64.RawURLEncoding for client_secret so a strict decode is
	// the correct shape check.
	decoded, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil {
		t.Fatalf("client_secret %q is not base64url-no-padding: %v", secret, err)
	}
	if len(decoded) < 32 {
		t.Errorf("client_secret entropy = %d bytes; want ≥ 32 (256 bits)", len(decoded))
	}
}

// TestScenario_DCR_SEC_07_SecretMaskedInLogs is OOS — see catalog out_of_scope_reason.
func TestScenario_DCR_SEC_07_SecretMaskedInLogs(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-SEC-07 (see catalog out_of_scope_reason)")
}

func TestScenario_DCR_IAT_01_FixedStringIATRequiresBearer(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-IAT-01 (see catalog out_of_scope_reason)")
}

func TestScenario_DCR_IAT_02_AdapterIATEntityRequired(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-IAT-02 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_IAT_03_IATCreationAPIAvailable is OOS — see catalog out_of_scope_reason.
func TestScenario_DCR_IAT_03_IATCreationAPIAvailable(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-IAT-03 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_IAT_04_MissingOrInvalidIATIs401 confirms that POST
// /register without an Authorization header yields 401 invalid_token.
// Presenting an unknown bearer also yields 401 invalid_token.
//
// Spec: RFC 6750 §3.1 / RFC 7591 §3.
func TestScenario_DCR_IAT_04_MissingOrInvalidIATIs401(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	missing := f.post(t, "", "", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	defer func() { _ = missing.Body.Close() }()
	if missing.StatusCode != http.StatusUnauthorized {
		raw, _ := io.ReadAll(missing.Body)
		t.Fatalf("missing IAT status=%d want 401 body=%s", missing.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, missing)
	if got, _ := body["error"].(string); got != "invalid_token" {
		t.Errorf("error=%q want invalid_token", got)
	}

	// Unknown / never-issued bearer.
	bad := f.post(t, "an-iat-the-op-never-issued", "", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	defer func() { _ = bad.Body.Close() }()
	if bad.StatusCode != http.StatusUnauthorized {
		raw, _ := io.ReadAll(bad.Body)
		t.Fatalf("unknown IAT status=%d want 401 body=%s", bad.StatusCode, raw)
	}
	body2 := scenariokit.DecodeJSON(t, bad)
	if got, _ := body2["error"].(string); got != "invalid_token" {
		t.Errorf("unknown IAT error=%q want invalid_token", got)
	}
}

// TestScenario_DCR_IAT_05_IATEntityAttachedToContext is OOS — see catalog out_of_scope_reason.
func TestScenario_DCR_IAT_05_IATEntityAttachedToContext(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-IAT-05 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_IAT_06_PublicDCRSupportedButDiscouraged confirms
// that op.DynamicRegistration{Open: true} admits POST /register without
// an Initial Access Token (the "public DCR" mode). The wire shape is a
// 201 Created carrying a fresh client_id, and the OP MUST stamp a
// dcr.open_registration_used audit event so operators can quantify the
// usage of the discouraged mode.
//
// Spec: OWASP / RFC 7591 §5.2.
func TestScenario_DCR_IAT_06_PublicDCRSupportedButDiscouraged(t *testing.T) {
	t.Parallel()

	audit := scenariokit.NewAuditCapture()
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithDynamicRegistration(op.DynamicRegistration{Open: true}),
		op.WithAuditLogger(audit.Logger()),
	))
	endpoint := tk.Server.URL + "/oidc/register"
	body, _ := json.Marshal(map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 201 (Open=true must admit no-bearer); body=%s", resp.StatusCode, raw)
	}
	out := scenariokit.DecodeJSON(t, resp)
	if cid, _ := out["client_id"].(string); cid == "" {
		t.Errorf("client_id missing from open-DCR response: %+v", out)
	}
	if got := audit.EventsByName(string(opaudit.DCROpenRegistrationUsed)); len(got) != 1 {
		t.Errorf("dcr.open_registration_used emitted %d times, want 1; events=%v",
			len(got), audit.Events())
	}
}

// TestScenario_DCR_IAT_07_ManipulatedIATRejected confirms that a
// truncated / mutated IAT value yields 401 invalid_token.
//
// Spec: RFC 6750 §3.1.
func TestScenario_DCR_IAT_07_ManipulatedIATRejected(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	iat := f.mintIAT(t)
	if len(iat) < 4 {
		t.Fatalf("IAT %q too short to mutate", iat)
	}
	mangled := iat[:len(iat)-2] + "AA" // change the last two characters
	if mangled == iat {
		mangled = iat[:len(iat)-2] + "BB"
	}
	resp := f.post(t, mangled, "", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 401 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_token" {
		t.Errorf("error=%q want invalid_token", got)
	}
}

// TestScenario_DCR_RAT_01_RATIssuedByDefault confirms that POST
// /register issues a Registration Access Token and surfaces it
// alongside registration_client_uri in the response body.
//
// Spec: RFC 7592 §3.
func TestScenario_DCR_RAT_01_RATIssuedByDefault(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	cid, _, rat, body := f.register(t, nil)
	if rat == "" {
		t.Errorf("registration_access_token missing: %+v", body)
	}
	uri, _ := body["registration_client_uri"].(string)
	if uri == "" {
		t.Errorf("registration_client_uri missing: %+v", body)
	}
	if !strings.HasSuffix(uri, "/oidc/register/"+cid) {
		t.Errorf("registration_client_uri=%q must end with /oidc/register/%s", uri, cid)
	}
}

// TestScenario_DCR_RAT_02_RATIssuanceCanBeSuppressed is OOS — see catalog out_of_scope_reason.
func TestScenario_DCR_RAT_02_RATIssuanceCanBeSuppressed(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-RAT-02 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_RAT_03_RATIssuanceFunctionTrue is OOS — see catalog out_of_scope_reason.
func TestScenario_DCR_RAT_03_RATIssuanceFunctionTrue(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-RAT-03 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_RAT_04_RATBoundToIssuingClient confirms that an RAT
// minted for client A cannot be replayed against client B's
// /register/{client_id}; the OP responds 401 invalid_token. (The
// registration_management catalog covers the management-side semantics
// in detail; this is the smoke test from the dynamic_registration
// surface.)
//
// Spec: RFC 7592 §2.
func TestScenario_DCR_RAT_04_RATBoundToIssuingClient(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	_, _, ratA, _ := f.register(t, nil)
	cidB, _, _, _ := f.register(t, nil)

	// Replay client A's RAT against client B's record.
	target := f.endpoint + "/" + cidB
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+ratA)
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 401 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_token" {
		t.Errorf("error=%q want invalid_token", got)
	}
}

// TestScenario_DCR_CTX_01_EntitiesContainClientAndRAT is OOS — see catalog out_of_scope_reason.
func TestScenario_DCR_CTX_01_EntitiesContainClientAndRAT(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-CTX-01 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_CTX_02_EntitiesIncludeIATWhenInUse is OOS — see catalog out_of_scope_reason.
func TestScenario_DCR_CTX_02_EntitiesIncludeIATWhenInUse(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-CTX-02 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_CTX_03_EntitiesOmitRATWhenSuppressed is OOS — see catalog out_of_scope_reason.
func TestScenario_DCR_CTX_03_EntitiesOmitRATWhenSuppressed(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-CTX-03 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_STATIC_01_AdapterFindReturnsBothKinds confirms that
// the public store API resolves both static (op.WithStaticClients-
// seeded) and DCR-issued clients via the same GetClient call. The
// only structural difference is the Source field
// (ClientSourceStatic vs ClientSourceDynamic).
//
// Spec: OP design.
func TestScenario_DCR_STATIC_01_AdapterFindReturnsBothKinds(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	staticClient := f.tk.RegisterClient(t, testkit.ClientFixture{
		ID:           "static-rp",
		PublicClient: true,
		RedirectURIs: []string{"https://rp.test.invalid/cb"},
	})
	dynamicID, _, _, _ := f.register(t, nil)

	gotStatic, err := f.tk.Store.GetClient(context.Background(), staticClient.ID)
	if err != nil {
		t.Fatalf("GetClient(static): %v", err)
	}
	gotDynamic, err := f.tk.Store.GetClient(context.Background(), dynamicID)
	if err != nil {
		t.Fatalf("GetClient(dynamic): %v", err)
	}
	if gotStatic.Source == store.ClientSourceDynamic {
		t.Errorf("static client Source=%v want non-dynamic", gotStatic.Source)
	}
	if gotDynamic.Source != store.ClientSourceDynamic {
		t.Errorf("dynamic client Source=%v want %v", gotDynamic.Source, store.ClientSourceDynamic)
	}
	if gotStatic.ID == gotDynamic.ID {
		t.Errorf("static and dynamic clients share id %q", gotStatic.ID)
	}
}

// TestScenario_DCR_STATIC_02_StaticClientsHaveNoRAT confirms that
// static (op.WithStaticClients-seeded / RegisterClient-seeded) clients
// never receive a Registration Access Token, so RFC 7592 management
// operations against them are rejected. The OP returns 401
// invalid_token rather than 403 to defeat enumeration (a 403 would
// distinguish "static client exists" from "RAT mismatch"); the
// substantive contract — "no RAT, no manageability" — is the same.
//
// Spec: RFC 7592 §2.
func TestScenario_DCR_STATIC_02_StaticClientsHaveNoRAT(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	staticClient := f.tk.RegisterClient(t, testkit.ClientFixture{
		ID:           "static-no-rat",
		PublicClient: true,
		RedirectURIs: []string{"https://rp.test.invalid/cb"},
	})

	// Even with a syntactically valid bearer (we use a freshly minted
	// IAT to avoid dependence on RAT shape), the management endpoint
	// rejects the static client because no RAT row exists for it and
	// the client's Source != ClientSourceDynamic.
	bearer := f.mintIAT(t)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, f.endpoint+"/"+staticClient.ID, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 401 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_token" {
		t.Errorf("error=%q want invalid_token", got)
	}

	// Confirm the public store API agrees: no RAT row for the static
	// client.
	if _, err := f.tk.Store.RegistrationAccessTokens().GetByClientID(context.Background(), staticClient.ID); err == nil {
		t.Errorf("RegistrationAccessTokens.GetByClientID(%q) unexpectedly succeeded for static client", staticClient.ID)
	}
}

// TestScenario_DCR_GET_01_GetRequiresBearerRAT confirms that the
// management endpoint requires the RAT to flow through the
// Authorization: Bearer header. Passing access_token in the query
// string yields 401 invalid_token (no Bearer credential present).
//
// Spec: RFC 7592 §2.1.
func TestScenario_DCR_GET_01_GetRequiresBearerRAT(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	cid, _, rat, _ := f.register(t, nil)
	target := f.endpoint + "/" + cid + "?access_token=" + rat

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 401 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_token" {
		t.Errorf("error=%q want invalid_token", got)
	}
}

// TestScenario_DCR_GET_02_GetReturnsNonSecretMetadata confirms the GET
// /register/{client_id} response carries every non-secret metadata
// field. client_secret is included only when the registered
// authentication method consumes it. Read-back of a confidential
// client must echo the client_id; read-back of a public client (auth
// method "none") MUST omit client_secret.
//
// Spec: RFC 7592 §2.1.
func TestScenario_DCR_GET_02_GetReturnsNonSecretMetadata(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	// Public client: client_secret is never minted, so it must be
	// absent from the GET response.
	cid, _, rat, _ := f.register(t, map[string]any{
		"redirect_uris":              []string{"https://rp.test.invalid/cb"},
		"token_endpoint_auth_method": "none",
		"client_name":                "Public Client",
	})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, f.endpoint+"/"+cid, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+rat)
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 200 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["client_id"].(string); got != cid {
		t.Errorf("client_id=%q want %q", got, cid)
	}
	if got, _ := body["client_name"].(string); got != "Public Client" {
		t.Errorf("client_name=%q want %q", got, "Public Client")
	}
	if _, present := body["client_secret"]; present {
		t.Errorf("client_secret MUST be absent for auth_method=none, got body=%+v", body)
	}
}

// TestScenario_DCR_GET_03_GetSetsNoStore confirms that the management
// endpoint stamps Cache-Control: no-store on the GET response so
// intermediate caches cannot retain client metadata. The OP applies
// the same header to every dynamic-registration response (success and
// error), and this row pins the GET facet.
//
// Spec: RFC 7592 §2.1.
func TestScenario_DCR_GET_03_GetSetsNoStore(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	cid, _, rat, _ := f.register(t, nil)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, f.endpoint+"/"+cid, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+rat)
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 200 body=%s", resp.StatusCode, raw)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control=%q want no-store", got)
	}
}

func TestScenario_DCR_GET_04_CrossClientRATAutoDestroyed(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-GET-04 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_GET_05_ManipulatedRATRejected confirms that GET
// /register/{client_id} with a truncated or otherwise mutated RAT
// yields 401 invalid_token.
//
// Spec: RFC 6750 §3.1.
func TestScenario_DCR_GET_05_ManipulatedRATRejected(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	cid, _, rat, _ := f.register(t, nil)
	if len(rat) < 4 {
		t.Fatalf("RAT %q too short", rat)
	}
	mangled := rat[:len(rat)-2] + "ZZ"
	if mangled == rat {
		mangled = rat[:len(rat)-2] + "YY"
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, f.endpoint+"/"+cid, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+mangled)
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 401 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_token" {
		t.Errorf("error=%q want invalid_token", got)
	}
}

func TestScenario_DCR_GET_06_StaticClientReadForbidden(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-GET-06 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_VAL_01_RedirectURIsArrayMinOne confirms that a
// redirect_uri carrying a fragment is rejected with 400
// invalid_redirect_uri (the array+min-one rule is exercised by
// DCR-EP-03; the fragment rule is the per-entry shape check).
//
// Spec: RFC 6749 §3.1.2 / OIDC Dynamic Client Registration 1.0 §2.
func TestScenario_DCR_VAL_01_RedirectURIsArrayMinOne(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	resp := f.post(t, f.mintIAT(t), "", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb#frag"},
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_redirect_uri" {
		t.Errorf("error=%q want invalid_redirect_uri", got)
	}
}

// TestScenario_DCR_VAL_02_ApplicationTypeURIScheme confirms the
// scheme-policy split: web clients require https; non-https web
// redirect_uris are rejected with 400 invalid_redirect_uri.
//
// Spec: OpenID Connect Core 1.0 §2.
func TestScenario_DCR_VAL_02_ApplicationTypeURIScheme(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	// http://app.example/cb is neither https nor a loopback IP, so the
	// web-client policy rejects it.
	resp := f.post(t, f.mintIAT(t), "", map[string]any{
		"redirect_uris":    []string{"http://app.example/cb"},
		"application_type": "web",
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_redirect_uri" {
		t.Errorf("error=%q want invalid_redirect_uri", got)
	}
}

// TestScenario_DCR_VAL_03_GrantTypesMustBeSupported confirms that a
// grant_type outside the OP's AllowedGrantTypes set is rejected with
// 400 invalid_client_metadata.
//
// Spec: RFC 7591 §2 / RFC 7592 §2.
func TestScenario_DCR_VAL_03_GrantTypesMustBeSupported(t *testing.T) {
	t.Parallel()

	// Default AllowedGrantTypes = {authorization_code, refresh_token}.
	// urn:ietf:params:oauth:grant-type:jwt-bearer is implemented
	// (op.WithJWTBearerGrant) but stays outside that default set, so
	// registration refuses it unless the embedder allows it.
	f := newDCRFixture(t)
	resp := f.post(t, f.mintIAT(t), "", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
		"grant_types":   []string{"urn:ietf:params:oauth:grant-type:jwt-bearer"},
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_client_metadata" {
		t.Errorf("error=%q want invalid_client_metadata", got)
	}
}

func TestScenario_DCR_VAL_04_ResponseTypesAlignedWithGrants(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-VAL-04 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_VAL_05_JWKSAndJWKSURIExclusive confirms that
// supplying both jwks and jwks_uri is rejected with 400
// invalid_client_metadata.
//
// Spec: OpenID Connect Core 1.0 §16.5.
func TestScenario_DCR_VAL_05_JWKSAndJWKSURIExclusive(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	resp := f.post(t, f.mintIAT(t), "", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
		"jwks_uri":      "https://rp.test.invalid/jwks.json",
		"jwks": map[string]any{
			"keys": []any{},
		},
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_client_metadata" {
		t.Errorf("error=%q want invalid_client_metadata", got)
	}
}

// TestScenario_DCR_VAL_06_SectorIdentifierURIRules confirms that a
// sector_identifier_uri using a non-https scheme is rejected with 400
// invalid_client_metadata. (The full §8.1 fetch-and-contain rule is
// covered by integration tests in registrationendpoint; this scenario
// pins the wire-level scheme check that runs before any outbound
// fetch.)
//
// Spec: OpenID Connect Core 1.0 §8.1.
func TestScenario_DCR_VAL_06_SectorIdentifierURIRules(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	resp := f.post(t, f.mintIAT(t), "", map[string]any{
		"redirect_uris":         []string{"https://rp.test.invalid/cb"},
		"sector_identifier_uri": "http://rp.test.invalid/sector.json",
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_client_metadata" {
		t.Errorf("error=%q want invalid_client_metadata", got)
	}
}

// newPairwiseDCRFixture is [newDCRFixture] with pairwise subjects
// enabled, which is what makes subject_type=pairwise acceptable at
// registration. Without the option every pairwise registration is
// refused before the per-host rule is consulted, so the fixture is the
// precondition for observing DCR-VAL-07 at all.
func newPairwiseDCRFixture(t *testing.T) *dcrFixture {
	t.Helper()
	salt := bytes.Repeat([]byte{0x2a}, 32)
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithDynamicRegistration(op.DynamicRegistration{}),
		op.WithPairwiseSubject(salt),
	))
	return &dcrFixture{
		tk:       tk,
		endpoint: tk.Server.URL + "/oidc/register",
	}
}

// TestScenario_DCR_VAL_07_PairwiseHostHomogeneityWithoutSector confirms
// that a subject_type=pairwise registration which omits
// sector_identifier_uri must keep every redirect_uri on one host:
// redirect URIs spanning two hosts are refused with 400
// invalid_client_metadata, while a multi-URI registration sharing one
// host is accepted.
//
// The rule is what keeps a pairwise sub stable. The sector falls back
// to the host of the registered redirect URI when no
// sector_identifier_uri is supplied, so a client registering two hosts
// has no single sector to derive from — accepting it would let the
// subject it receives depend on which URI the OP happened to read.
//
// Spec: OpenID Connect Core 1.0 §8.1.
func TestScenario_DCR_VAL_07_PairwiseHostHomogeneityWithoutSector(t *testing.T) {
	t.Parallel()

	t.Run("multi_host_rejected", func(t *testing.T) {
		t.Parallel()
		f := newPairwiseDCRFixture(t)
		resp := f.post(t, f.mintIAT(t), "", map[string]any{
			"redirect_uris": []string{
				"https://rp-a.test.invalid/cb",
				"https://rp-b.test.invalid/cb",
			},
			"subject_type": "pairwise",
		})
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusBadRequest {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
		}
		body := scenariokit.DecodeJSON(t, resp)
		if got, _ := body["error"].(string); got != "invalid_client_metadata" {
			t.Errorf("error=%q want invalid_client_metadata", got)
		}
	})

	t.Run("same_host_accepted", func(t *testing.T) {
		t.Parallel()
		f := newPairwiseDCRFixture(t)
		resp := f.post(t, f.mintIAT(t), "", map[string]any{
			"redirect_uris": []string{
				"https://rp-a.test.invalid/cb",
				"https://rp-a.test.invalid/cb2",
			},
			"subject_type": "pairwise",
		})
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusCreated {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("status=%d want 201 body=%s", resp.StatusCode, raw)
		}
		body := scenariokit.DecodeJSON(t, resp)
		if got, _ := body["subject_type"].(string); got != "pairwise" {
			t.Errorf("subject_type=%q want pairwise (body=%v)", got, body)
		}
	})
}

// TestScenario_DCR_VAL_08_TLSClientAuthFieldExclusivity confirms that the
// tls_client_auth_* members are accepted only with
// token_endpoint_auth_method=tls_client_auth, which in turn requires
// exactly one of them.
//
// Spec: RFC 8705 §2.1.2.
func TestScenario_DCR_VAL_08_TLSClientAuthFieldExclusivity(t *testing.T) {
	t.Parallel()

	f := newMTLSDCRFixture(t)
	for name, body := range map[string]map[string]any{
		"matcher on private_key_jwt": { //nolint:gosec // G101 false positive: auth-method metadata, not a credential.
			"token_endpoint_auth_method": "private_key_jwt",
			"jwks_uri":                   "https://rp.test.invalid/jwks.json",
			"tls_client_auth_san_uri":    "spiffe://example.com/rp",
		},
		"tls_client_auth without matcher": {"token_endpoint_auth_method": "tls_client_auth"}, //nolint:gosec // G101 false positive: auth-method metadata, not a credential.
	} {
		body["redirect_uris"] = []string{"https://rp.test.invalid/cb"}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mtlsAssertRegistrationRejected(t, f, body)
		})
	}
	f.register(t, map[string]any{ //nolint:gosec // G101 false positive: auth-method metadata, not a credential.
		"redirect_uris":              []string{"https://rp.test.invalid/cb"},
		"token_endpoint_auth_method": "tls_client_auth",
		"tls_client_auth_san_ip":     "192.0.2.10",
	})
}

func TestScenario_DCR_VAL_09_EncryptionAlgsBoundedByEnabledJWA(t *testing.T) {
	t.Parallel()
	t.Skip("out-of-scope: DCR-VAL-09 (see catalog out_of_scope_reason)")
}

// TestScenario_DCR_VAL_10_DefaultMaxAgeNonNegative confirms that a
// negative default_max_age is rejected with 400 invalid_client_metadata.
// A non-negative value (e.g. 0) MUST be accepted because OIDC Core 1.0
// §2 admits 0 as "no upper bound on the elapsed authentication age".
//
// Spec: OpenID Connect Core 1.0 §2.
func TestScenario_DCR_VAL_10_DefaultMaxAgeNonNegative(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	resp := f.post(t, f.mintIAT(t), "", map[string]any{
		"redirect_uris":   []string{"https://rp.test.invalid/cb"},
		"default_max_age": -1,
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_client_metadata" {
		t.Errorf("error=%q want invalid_client_metadata", got)
	}
}

// TestScenario_DCR_VAL_11_RequestObjectAlgNoneRejected confirms that a
// request_object_signing_alg of "none" is rejected with 400
// invalid_client_metadata. v1.0 admits only RS256 / PS256 / ES256 /
// EdDSA on the request-object signing surface; "none" is explicitly
// outside the allowlist because an unsigned request object defeats
// JAR's authenticity guarantee (RFC 9101 §10.5).
//
// Spec: OpenID Connect Core 1.0 §6 / RFC 9101.
func TestScenario_DCR_VAL_11_RequestObjectAlgNoneRejected(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	resp := f.post(t, f.mintIAT(t), "", map[string]any{
		"redirect_uris":              []string{"https://rp.test.invalid/cb"},
		"request_object_signing_alg": "none",
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want 400 body=%s", resp.StatusCode, raw)
	}
	body := scenariokit.DecodeJSON(t, resp)
	if got, _ := body["error"].(string); got != "invalid_client_metadata" {
		t.Errorf("error=%q want invalid_client_metadata", got)
	}
}

// TestScenario_DCR_ERR_01_ErrorCodesLimitedSet exercises the four
// admitted RFC 7591 §3.2.2 wire codes and confirms that no other
// error code can leak from the registration endpoint:
//   - invalid_redirect_uri (missing redirect_uris)
//   - invalid_client_metadata (unknown grant_type)
//   - invalid_request (wrong content-type)
//   - invalid_token (missing IAT)
//
// Spec: RFC 7591 §3.2.2.
func TestScenario_DCR_ERR_01_ErrorCodesLimitedSet(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	allowed := map[string]struct{}{
		"invalid_redirect_uri":    {},
		"invalid_client_metadata": {},
		"invalid_request":         {},
		"invalid_token":           {},
	}

	cases := []struct {
		name        string
		bearer      string
		contentType string
		body        any
		wantCode    string
	}{
		{
			name:     "missing redirect_uris -> invalid_redirect_uri",
			bearer:   f.mintIAT(t),
			body:     map[string]any{"client_name": "no-redirect"},
			wantCode: "invalid_redirect_uri",
		},
		{
			name:   "unknown grant_type -> invalid_client_metadata",
			bearer: f.mintIAT(t),
			body: map[string]any{
				"redirect_uris": []string{"https://rp.test.invalid/cb"},
				"grant_types":   []string{"impossible"},
			},
			wantCode: "invalid_client_metadata",
		},
		{
			name:        "wrong content-type -> invalid_request",
			bearer:      f.mintIAT(t),
			contentType: "application/x-www-form-urlencoded",
			body: map[string]any{
				"redirect_uris": []string{"https://rp.test.invalid/cb"},
			},
			wantCode: "invalid_request",
		},
		{
			name:     "missing bearer -> invalid_token",
			bearer:   "",
			body:     map[string]any{"redirect_uris": []string{"https://rp.test.invalid/cb"}},
			wantCode: "invalid_token",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp := f.post(t, tc.bearer, tc.contentType, tc.body)
			defer func() { _ = resp.Body.Close() }()
			body := scenariokit.DecodeJSON(t, resp)
			got, _ := body["error"].(string)
			if got != tc.wantCode {
				t.Errorf("error=%q want %q", got, tc.wantCode)
			}
			if _, ok := allowed[got]; !ok {
				t.Errorf("error=%q not in the §3.2.2 admitted set", got)
			}
		})
	}
}

// TestScenario_DCR_ERR_02_NoWWWAuthenticateOnNonBearer confirms the
// inverse of RFC 6750 §3: Bearer-scheme errors (missing IAT) carry a
// WWW-Authenticate challenge so RFC 6750 RPs can react, while
// RFC 7591 §3.2.2 metadata-validation errors (which are not
// authentication failures) do NOT carry a WWW-Authenticate header
// because no scheme negotiation is in progress.
//
// Spec: RFC 6749 §5.2 / RFC 6750 §3.
func TestScenario_DCR_ERR_02_NoWWWAuthenticateOnNonBearer(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)

	// 1) Missing IAT -> 401 invalid_token; WWW-Authenticate: Bearer required.
	missing := f.post(t, "", "", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
	})
	defer func() { _ = missing.Body.Close() }()
	if missing.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing IAT status=%d want 401", missing.StatusCode)
	}
	if got := missing.Header.Get("WWW-Authenticate"); !strings.HasPrefix(strings.ToLower(got), "bearer") {
		t.Errorf("missing IAT WWW-Authenticate=%q must start with Bearer", got)
	}

	// 2) Bad metadata -> 400 invalid_client_metadata; WWW-Authenticate MUST be absent.
	bad := f.post(t, f.mintIAT(t), "", map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"},
		"grant_types":   []string{"impossible_grant"},
	})
	defer func() { _ = bad.Body.Close() }()
	if bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad metadata status=%d want 400", bad.StatusCode)
	}
	if got := bad.Header.Get("WWW-Authenticate"); got != "" {
		t.Errorf("metadata-validation response carries WWW-Authenticate=%q (must be absent)", got)
	}
}

// TestScenario_DCR_ERR_03_NoInternalDetailLeak confirms that the OP's
// error_description fields do not leak Go-internal detail: no stack
// traces, no file paths, no SQL, no struct dumps. The sample asserts
// the metadata-validation envelope (the most likely to embed a Go
// error) and the IAT-failure envelope.
//
// Spec: OWASP ASVS V8.
func TestScenario_DCR_ERR_03_NoInternalDetailLeak(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)

	cases := []struct {
		name   string
		bearer string
		body   map[string]any
	}{
		{
			name:   "metadata validation",
			bearer: f.mintIAT(t),
			body: map[string]any{
				"redirect_uris": []string{"https://rp.test.invalid/cb"},
				"grant_types":   []string{"impossible_grant"},
			},
		},
		{
			name:   "missing IAT",
			bearer: "",
			body:   map[string]any{"redirect_uris": []string{"https://rp.test.invalid/cb"}},
		},
	}
	leaks := []string{
		".go:",       // stack-trace file:line
		"goroutine ", // panic preamble
		"/Users/",    // dev workstation path
		"runtime.",   // Go runtime symbol
		"SELECT ",    // SQL statement
		"INSERT ",    // SQL statement
		"github.com/libraz/go-oidc-provider/internal/", // internal pkg path
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp := f.post(t, tc.bearer, "", tc.body)
			defer func() { _ = resp.Body.Close() }()
			body := scenariokit.DecodeJSON(t, resp)
			desc, _ := body["error_description"].(string)
			for _, needle := range leaks {
				if strings.Contains(desc, needle) {
					t.Errorf("error_description=%q leaks internal detail %q", desc, needle)
				}
			}
		})
	}
}

// TestScenario_DCR_VAL_12_URIMembersShareOneShape pins that no URI member
// accepts a fragment delimiter or an unusable port that another refuses.
//
// Spec: RFC 3986 §3.2.3 / §3.5.
func TestScenario_DCR_VAL_12_URIMembersShareOneShape(t *testing.T) {
	t.Parallel()

	tk := newPairwiseDCRProvider(t)
	for _, member := range []string{
		"redirect_uris", "post_logout_redirect_uris", "jwks_uri", "logo_uri", "client_uri", "policy_uri",
		"tos_uri", "initiate_login_uri", "backchannel_logout_uri", "sector_identifier_uri",
	} {
		for raw, rule := range map[string]string{
			"https://rp.example.com/x#":      "fragment",
			"https://rp.example.com:0/x":     "port",
			"https://rp.example.com:99999/x": "port",
		} {
			body := map[string]any{"redirect_uris": []string{"https://rp.example.com/cb"}, member: raw}
			if strings.HasSuffix(member, "uris") {
				body[member] = []string{raw}
			}
			status, resp := postPairwiseRegistration(t, tk, body)
			desc, _ := resp["error_description"].(string)
			if status != http.StatusBadRequest || !strings.Contains(desc, rule) {
				t.Errorf("%s=%s: %d %v, want 400 naming the %s", member, raw, status, resp, rule)
			}
		}
	}
}

// TestScenario_DCR_VAL_13_LoopbackPortZero registers the any-port form of a
// loopback URI and signs in on an ephemeral port.
//
// Spec: RFC 8252 §7.3.
func TestScenario_DCR_VAL_13_LoopbackPortZero(t *testing.T) {
	t.Parallel()

	const callback = "http://127.0.0.1:53111/cb"
	tk := newPairwiseDCRProvider(t)
	metadata := map[string]any{
		"redirect_uris": []string{"http://127.0.0.1:0/cb"}, "post_logout_redirect_uris": []string{"http://127.0.0.1:0/out"},
		"application_type": "native", "token_endpoint_auth_method": "none", "scope": "openid",
	}
	status, created := postPairwiseRegistration(t, tk, metadata)
	if status != http.StatusCreated {
		t.Fatalf("register: %d %v", status, created)
	}
	id, _ := created["client_id"].(string)
	rat, _ := created["registration_access_token"].(string)
	put := rmManage(t, tk, http.MethodPut, tk.Server.URL+"/oidc/register/"+id, rat, metadata)
	_ = put.Body.Close()
	if put.StatusCode != http.StatusOK {
		t.Fatalf("PUT status=%d want 200", put.StatusCode)
	}

	pkce := scenariokit.NewPKCEPair("")
	flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: id, RedirectURI: callback, Scope: "openid", PKCE: pkce,
	})
	if flow.Code == "" {
		t.Fatalf("authorize: %s", flow.Location)
	}
	tok := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: callback, Verifier: pkce.Verifier, Extra: url.Values{"client_id": {id}},
	})
	if tok.IDToken == "" {
		t.Errorf("no ID token on the ephemeral port: %d %v", tok.StatusCode, tok.Raw)
	}

	metadata["token_endpoint_auth_method"], metadata["application_type"] = "client_secret_basic", "web"
	if status, resp := postPairwiseRegistration(t, tk, metadata); status != http.StatusBadRequest {
		t.Errorf("confidential web client: %d %v, want 400", status, resp)
	}
}

// TestScenario_DCR_VAL_14_MetadataEveryStoreHolds registers and updates with
// metadata the narrowest shipped store cannot hold.
func TestScenario_DCR_VAL_14_MetadataEveryStoreHolds(t *testing.T) {
	t.Parallel()

	tk := newPairwiseDCRProvider(t)
	metadata := func(member string, value any) map[string]any {
		return map[string]any{"redirect_uris": []string{"https://rp.example.com/cb"}, "scope": "openid", member: value}
	}
	refusals := map[string]any{
		"client_name": strings.Repeat("n", 256),
		"contacts":    []string{"a\x00b"},
	}
	for member, value := range refusals {
		status, resp := postPairwiseRegistration(t, tk, metadata(member, value))
		desc, _ := resp["error_description"].(string)
		if status != http.StatusBadRequest || resp["error"] != "invalid_client_metadata" || !strings.HasPrefix(desc, member+" ") {
			t.Errorf("POST %s: %d %v, want 400 invalid_client_metadata naming it", member, status, resp)
		}
	}

	name := strings.Repeat("\u9375", 255)
	status, created := postPairwiseRegistration(t, tk, metadata("client_name", name))
	if status != http.StatusCreated || created["client_name"] != name {
		t.Fatalf("client_name of 255 characters: %d %v, want 201", status, created)
	}
	id, _ := created["client_id"].(string)
	rat, _ := created["registration_access_token"].(string)
	stored, err := tk.Store.GetClient(t.Context(), id)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	long := strings.Repeat("s", 300)
	stored.ClientName = long
	if err := tk.Store.UpdateClient(t.Context(), stored); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	put := func(name string, want int) {
		body := metadata("client_name", name)
		body["client_id"] = id
		resp := rmManage(t, tk, http.MethodPut, tk.Server.URL+"/oidc/register/"+id, rat, body)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("PUT with a name of %d characters: %d, want %d", len(name), resp.StatusCode, want)
		}
	}
	put(long+"s", http.StatusBadRequest)
	put(long, http.StatusOK)
}
