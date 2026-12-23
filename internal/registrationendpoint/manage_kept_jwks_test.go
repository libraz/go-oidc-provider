package registrationendpoint_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestManage_Update_KeepsStoredKeyBytes sends a set that compares equal to
// the stored one only because a member is repeated. The stored bytes stay, so
// a readable set is not replaced by an unreadable one.
func TestManage_Update_KeepsStoredKeyBytes(t *testing.T) {
	t.Parallel()
	f := newFixture(t, op.DynamicRegistration{})
	created := f.register(t, minimalMetadata())
	client, err := f.prov.Store.GetClient(t.Context(), created.clientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	stored := []byte(keySet(usableKey("usable")))
	client.JWKs = stored
	if err := f.prov.Store.UpdateClient(t.Context(), client); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	metadata := minimalMetadata()
	metadata["client_name"] = "renamed"
	metadata["jwks"] = json.RawMessage(`{"keys":[{"x":"AAAA",` + ecMembers + `,"kid":"usable","use":"sig"}]}`)
	resp := f.manage(t, http.MethodPut, created.registrationClientURI, created.registrationAccessToken, metadata)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %v", resp.StatusCode, decodeBody(t, resp))
	}
	after, err := f.prov.Store.GetClient(t.Context(), created.clientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if after.ClientName != "renamed" {
		t.Errorf("the update was not applied: name = %q", after.ClientName)
	}
	if !bytes.Equal(after.JWKs, stored) {
		t.Errorf("stored jwks = %s, want %s", after.JWKs, stored)
	}
}
