package userinfo_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestHandler_AcceptQualityValues pins RFC 9110 §12.5.1 on the choice
// between the JSON and the JWT response.
func TestHandler_AcceptQualityValues(t *testing.T) {
	t.Parallel()
	f := newUserInfoFixture(t)
	f.putUser(t, "user-1", map[string]any{"email": "alice@example.com"})
	token := f.signAccessToken(t, nil)

	for accept, want := range map[string]string{
		"":                "application/json",
		"*/*":             "application/json",
		"application/jwt": "application/jwt",
		"application/jwt, application/json;q=0.5":     "application/jwt",
		"application/json, application/jwt;q=0.1":     "application/json",
		"application/jwt;q=0, application/json;q=0.5": "application/json",
	} {
		req := f.newGet(t, token)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp := f.doRequest(t, req)
		resp.Body.Close()
		if got := resp.Header.Get("Content-Type"); resp.StatusCode != http.StatusOK || !strings.HasPrefix(got, want) {
			t.Errorf("Accept %q: status=%d Content-Type=%q, want 200 %s", accept, resp.StatusCode, got, want)
		}
	}
}

// TestHandler_DeletedClientGetsNoJSONWithoutRevocation: with no revocation
// check to catch it, a deleted client's token must still not draw a
// plaintext body the client may have registered to receive encrypted.
func TestHandler_DeletedClientGetsNoJSONWithoutRevocation(t *testing.T) {
	t.Parallel()
	f := newUserInfoFixtureWithOptions(t,
		op.WithAccessTokenRevocationStrategy(op.AccessTokenRevocationStrategy(store.RevocationStrategyNone)))
	f.putUser(t, "user-1", map[string]any{"email": "alice@example.com"})
	token := f.signAccessToken(t, func(c *tokens.AccessTokenClaims) { c.Subject = "user-1" })
	if err := f.prov.Store.DeleteClient(context.Background(), fixtureClientID); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	resp := f.doRequest(t, f.newGet(t, token))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d, want 401", resp.StatusCode)
	}
	assertNoClaimLeak(t, resp)
}
