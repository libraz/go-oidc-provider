package scenarios_test

// Catalog: test/scenarios/catalog/dynamic_registration.yaml (DCR-VAL-15, DCR-VAL-16, DCR-VAL-18)
//          test/scenarios/catalog/registration_management.yaml (RM-PUT-19)

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// servedAlgMembers maps each alg member a client may register to the discovery
// list that advertises it and a value the list holds when its feature is on.
var servedAlgMembers = map[string]struct{ list, value string }{
	"id_token_encrypted_response_alg":      {"id_token_encryption_alg_values_supported", "RSA-OAEP-256"},
	"userinfo_encrypted_response_alg":      {"userinfo_encryption_alg_values_supported", "RSA-OAEP-256"},
	"authorization_encrypted_response_alg": {"authorization_encryption_alg_values_supported", "RSA-OAEP-256"},
	"introspection_encrypted_response_alg": {"introspection_encryption_alg_values_supported", "RSA-OAEP-256"},
	"request_object_encryption_alg":        {"request_object_encryption_alg_values_supported", "RSA-OAEP-256"},
	"request_object_signing_alg":           {"request_object_signing_alg_values_supported", "PS256"},
	"introspection_signed_response_alg":    {"introspection_signing_alg_values_supported", "ES256"},
	"authorization_signed_response_alg":    {"authorization_signing_alg_values_supported", "ES256"},
	"userinfo_signed_response_alg":         {"userinfo_signing_alg_values_supported", "ES256"},
	"id_token_signed_response_alg":         {"id_token_signing_alg_values_supported", "ES256"},
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	return key
}

func rsaClientJWKS(key *rsa.PublicKey) map[string]any {
	enc := base64.RawURLEncoding.EncodeToString
	return map[string]any{"keys": []any{map[string]any{
		"kty": "RSA", "kid": "rp",
		"n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes()),
	}}}
}

// TestScenario_DCR_VAL_15_AlgMembersFollowDiscovery registers every alg member
// at OPs with different features: accepted exactly when discovery lists it, but
// one for request objects is left out instead of refused.
//
// Spec: RFC 7591 §2 / RFC 8414 §2.
func TestScenario_DCR_VAL_15_AlgMembersFollowDiscovery(t *testing.T) {
	t.Parallel()

	jwks := rsaClientJWKS(&newRSAKey(t).PublicKey)
	encryption := op.WithEncryptionKeyset(op.EncryptionKeyset{{KeyID: "op-enc", PrivateKey: newRSAKey(t)}})
	seen := map[string]map[bool]bool{}
	for name, opts := range map[string][]op.Option{
		"no feature":      nil,
		"encryption only": {encryption},
		"every feature": {
			encryption, op.WithFeature(feature.PAR), op.WithFeature(feature.JAR),
			op.WithFeature(feature.JARM), op.WithFeature(feature.Introspect),
		},
	} {
		tk := testkit.NewProvider(t, testkit.WithOptions(append(opts, op.WithDynamicRegistration(op.DynamicRegistration{}))...))
		f := &dcrFixture{tk: tk, endpoint: tk.Server.URL + "/oidc/register"}
		_, _, doc := fetchDiscovery(t, tk.Server.URL)
		_, _, _, defaults := f.register(t, nil)
		for member, want := range servedAlgMembers {
			if _, advertised := doc[want.list]; !advertised && defaults[member] != nil {
				t.Errorf("%s: the response defaults %s = %v, which is not advertised", name, member, defaults[member])
			}
		}
		if _, jarm := doc["authorization_signing_alg_values_supported"]; jarm != (defaults["authorization_signed_response_alg"] != nil) {
			t.Errorf("%s: authorization_signed_response_alg = %v with JARM advertised = %t", name, defaults["authorization_signed_response_alg"], jarm)
		}
		for member, want := range servedAlgMembers {
			_, advertised := doc[want.list]
			if seen[member] == nil {
				seen[member] = map[bool]bool{}
			}
			seen[member][advertised] = true
			sent := map[string]any{"redirect_uris": []string{"https://rp.test.invalid/cb"}, "jwks": jwks, member: want.value}
			if strings.Contains(member, "encrypt") {
				sent[strings.TrimSuffix(member, "alg")+"enc"] = "A256GCM"
			}
			resp := f.post(t, f.mintIAT(t), "", sent)
			body := scenariokit.DecodeJSON(t, resp)
			_ = resp.Body.Close()
			if advertised {
				if resp.StatusCode != http.StatusCreated {
					t.Errorf("%s: %s is advertised, registration = %d %v", name, member, resp.StatusCode, body)
				}
				continue
			}
			if strings.HasPrefix(member, "request_object_") {
				// Declares what the client would send, so it is left out.
				if _, reported := body[member]; resp.StatusCode != http.StatusCreated || reported {
					t.Errorf("%s: %s is not advertised, registration = %d %v; want 201 without it", name, member, resp.StatusCode, body)
				}
				continue
			}
			description, _ := body["error_description"].(string)
			if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_client_metadata" || !strings.Contains(description, member) {
				t.Errorf("%s: %s is not advertised, registration = %d %v; want 400 invalid_client_metadata naming it", name, member, resp.StatusCode, body)
			}
		}
	}
	for member, states := range seen {
		// The authorization_code grant alone serves these.
		always := strings.HasPrefix(member, "id_token_") || strings.HasPrefix(member, "userinfo_")
		if !states[true] || !always && !states[false] {
			t.Errorf("%s was tried only with advertised = %v", member, states)
		}
	}
}

// TestScenario_DCR_VAL_16_GrantsFollowTheOP refuses a grant the OP does not
// have, also where a registration names none and gets the default.
//
// Spec: RFC 7591 §2 / §3.2.2.
func TestScenario_DCR_VAL_16_GrantsFollowTheOP(t *testing.T) {
	t.Parallel()

	base := withoutLogin(t, op.WithGrants(grant.ClientCredentials), op.WithDynamicRegistration(op.DynamicRegistration{Open: true}))
	for name, tc := range map[string]struct {
		grants any
		names  string
	}{
		"default":            {nil, "the OP offers no grant a registered client can use"},
		"authorization_code": {[]string{"authorization_code"}, "authorization_code"},
		"refresh_token":      {[]string{"refresh_token"}, "refresh_token"},
	} {
		body := map[string]any{"redirect_uris": []string{"https://rp.test.invalid/cb"}}
		if tc.grants != nil {
			body["grant_types"] = tc.grants
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/oidc/register", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /register: %v", err)
		}
		got := scenariokit.DecodeJSON(t, resp)
		_ = resp.Body.Close()
		description, _ := got["error_description"].(string)
		if resp.StatusCode != http.StatusBadRequest || got["error"] != "invalid_client_metadata" || !strings.Contains(description, tc.names) {
			t.Errorf("%s: %d %v, want 400 invalid_client_metadata with %q", name, resp.StatusCode, got, tc.names)
		}
	}
}

// TestScenario_DCR_VAL_18_MembersWithoutEffect registers members the OP does
// not implement, or that name their own default: accepted, not stored, and
// absent from the response.
//
// Spec: RFC 7591 §2 / §3.2.1.
func TestScenario_DCR_VAL_18_MembersWithoutEffect(t *testing.T) {
	t.Parallel()

	f := newDCRFixture(t)
	members := map[string]any{
		"frontchannel_logout_uri": "https://rp.test.invalid/frontchannel", "response_modes": []string{"query"},
		"userinfo_signed_response_alg": "none", "contacts": []string{},
		"tls_client_certificate_bound_access_tokens": false,
	}
	sent := maps.Clone(members)
	sent["redirect_uris"] = []string{"https://rp.test.invalid/cb"}
	id, _, _, body := f.register(t, sent)
	for member := range members {
		if got, reported := body[member]; reported {
			t.Errorf("%s = %v in the response, want it left out", member, got)
		}
	}
	record, err := f.tk.Store.GetClient(t.Context(), id)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if record.UserInfoSignedResponseAlg != "" || len(record.Contacts) != 0 {
		t.Errorf("stored userinfo_signed_response_alg = %q, contacts = %v; want neither", record.UserInfoSignedResponseAlg, record.Contacts)
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	if strings.Contains(strings.ToLower(string(raw)), "frontchannel") {
		t.Errorf("the record holds the front-channel logout URI: %s", raw)
	}
}

// TestScenario_RM_PUT_19_ClientOutlivesAGrant manages a client after its OP
// dropped the grant and the features the client was registered with.
//
// Spec: RFC 7592 §2.
func TestScenario_RM_PUT_19_ClientOutlivesAGrant(t *testing.T) {
	t.Parallel()

	encryption := op.WithEncryptionKeyset(op.EncryptionKeyset{{KeyID: "op-enc", PrivateKey: newRSAKey(t)}})
	tk := testkit.NewProvider(t, testkit.WithOptions(
		encryption, op.WithFeature(feature.Introspect), op.WithDynamicRegistration(op.DynamicRegistration{}),
	))
	created := rmRegisterClient(t, tk, map[string]any{
		"redirect_uris": []string{"https://rp.test.invalid/cb"}, "jwks": rsaClientJWKS(&newRSAKey(t).PublicKey),
		"grant_types":                     []string{"authorization_code"},
		"userinfo_encrypted_response_alg": "RSA-OAEP-256", "userinfo_encrypted_response_enc": "A256GCM",
		"introspection_signed_response_alg": "ES256",
	})
	base := withoutLoginOver(t, tk.Store, op.WithGrants(grant.ClientCredentials), op.WithDynamicRegistration(op.DynamicRegistration{}))
	uri, rat := base+"/oidc/register/"+created.clientID, created.registrationAccessToken
	do := func(method string, body any) (int, map[string]any) {
		resp := rmManage(t, tk, method, uri, rat, body)
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			return resp.StatusCode, nil
		}
		return resp.StatusCode, scenariokit.DecodeJSON(t, resp)
	}

	status, stored := do(http.MethodGet, nil)
	if status != http.StatusOK {
		t.Fatalf("GET = %d %v, want 200", status, stored)
	}
	for _, member := range []string{"registration_access_token", "registration_client_uri", "client_id_issued_at", "client_secret_expires_at"} {
		delete(stored, member)
	}
	for member, change := range map[string]map[string]any{
		"grant_types":                          {"grant_types": []string{"authorization_code", "client_credentials"}},
		"authorization_encrypted_response_alg": {"authorization_encrypted_response_alg": "RSA-OAEP-256", "authorization_encrypted_response_enc": "A256GCM"},
	} {
		changed := maps.Clone(stored)
		maps.Copy(changed, change)
		if status, body := do(http.MethodPut, changed); status != http.StatusBadRequest || body["error"] != "invalid_client_metadata" {
			t.Errorf("PUT with another %s = %d %v, want 400 invalid_client_metadata", member, status, body)
		}
	}
	status, updated := do(http.MethodPut, stored)
	if status != http.StatusOK {
		t.Fatalf("PUT as stored = %d %v, want 200", status, updated)
	}
	if rotated, _ := updated["registration_access_token"].(string); rotated != "" {
		rat = rotated
	}
	stored["grant_types"], stored["request_object_signing_alg"] = []string{"authorization_code", "refresh_token"}, "RS256"
	status, updated = do(http.MethodPut, stored)
	if grants, _ := updated["grant_types"].([]any); status != http.StatusOK || len(grants) != 1 || updated["request_object_signing_alg"] != nil {
		t.Fatalf("PUT adding refresh_token and request_object_signing_alg = %d %v, want 200 without them", status, updated)
	}
	if rotated, _ := updated["registration_access_token"].(string); rotated != "" {
		rat = rotated
	}
	if status, body := do(http.MethodDelete, nil); status != http.StatusNoContent {
		t.Errorf("DELETE = %d %v, want 204", status, body)
	}
}
