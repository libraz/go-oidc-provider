package tokenendpoint_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestCustomGrant_IDTokenFaultLeavesNoRefreshChain pins the issuance
// order: a response whose id_token cannot be built answers server_error,
// so no refresh chain may have been persisted or audited for it.
func TestCustomGrant_IDTokenFaultLeavesNoRefreshChain(t *testing.T) {
	t.Parallel()

	const grantURN = "urn:example:grant-type:idtoken-fault-refresh"
	handler := &recordingGrant{
		name: grantURN,
		response: op.CustomGrantResponse{
			AccessToken:       "test-access-token",
			IssueRefreshToken: true,
			Subject:           op.Subject("user-idtoken-fault"),
			Scope:             []string{"openid"},
			ExtraClaims:       map[string]any{"iss": "https://attacker.example"},
		},
	}
	f, capture := customGrantAuditFixture(t, handler)
	client, secret := customGrantRefreshClient(t, f.prov, "client-cg-idtoken-fault", grantURN, []string{"openid"}, nil)

	resp := f.post(t, url.Values{"grant_type": []string{grantURN}}, client.ID, secret)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status=%d want 500 body=%v", resp.StatusCode, decodeJSON(t, resp))
	}
	// token.issued fires exactly when a chain root is persisted.
	if rec := capture.findEvent(t, "token.issued"); rec != nil {
		t.Errorf("refresh chain persisted for a response that failed: %v", rec)
	}
}
