package grantmgmtendpoint_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/grantmgmtendpoint"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestHandler_StoredScopeWithSpaceIsLeftOut pins that a query does not report
// a stored entry holding a space as the scopes it would read as.
func TestHandler_StoredScopeWithSpaceIsLeftOut(t *testing.T) {
	t.Parallel()

	f := newFixture(t, func(d *grantmgmtendpoint.Deps) { d.QueryEnabled = true })
	if err := f.store.Grants().Save(t.Context(), &store.Grant{
		ID: "grant-stored-scope", Subject: "user-gm", ClientID: f.client.ID,
		Scope: []string{"openid", "read", "a b"}, CreatedAt: f.clock.now, UpdatedAt: f.clock.now,
	}); err != nil {
		t.Fatalf("Grants.Save: %v", err)
	}
	resp := f.do(t, http.MethodGet, "grant-stored-scope")
	defer resp.Body.Close()
	var body struct {
		Scopes []struct{ Scope string }
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || len(body.Scopes) != 1 || body.Scopes[0].Scope != "openid read" {
		t.Errorf("answer = %d %+v, want scope %q", resp.StatusCode, body, "openid read")
	}
}
