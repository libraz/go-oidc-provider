package introspectendpoint_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestHandler_StoredScopeWithSpaceIsLeftOut pins that a record entry holding a
// space is not reported as the scopes it would read as.
func TestHandler_StoredScopeWithSpaceIsLeftOut(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	client, secret := f.confidentialClient(t, "client-stored-scope")
	client.Scopes = append(client.Scopes, "read")
	if err := f.prov.Store.UpdateClient(t.Context(), client); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	held := []string{"openid", "read", "a b"}
	f.saveOpaqueAccessToken(t, &store.OpaqueAccessToken{
		ID: "opaque-stored-scope", Subject: "user-stored-scope", ClientID: client.ID, Scope: held,
		Audience: f.prov.Issuer, IssuedAt: f.clock.now, ExpiresAt: f.clock.now.Add(time.Hour),
	})
	f.saveRefreshToken(t, &store.RefreshToken{
		ID: "rt-stored-scope", ClientID: client.ID, Subject: "user-stored-scope", Scope: held,
		ExpiresAt: f.clock.now.Add(time.Hour), CreatedAt: f.clock.now,
	})
	for _, token := range []string{"opaque-stored-scope", "rt-stored-scope"} {
		resp := f.post(t, url.Values{"token": {token}}, client.ID, secret)
		body := decodeJSON(t, resp)
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || body["scope"] != "openid read" {
			t.Errorf("%s: %d %v, want scope %q", token, resp.StatusCode, body, "openid read")
		}
	}
}
