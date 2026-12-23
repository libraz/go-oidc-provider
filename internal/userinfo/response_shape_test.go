package userinfo_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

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

// TestHandler_RegisteredSigningAlgSelectsTheJWT: a client that registered
// userinfo_signed_response_alg receives a signed response whatever it
// accepts; "none" names the JSON default, which Accept still overrides.
func TestHandler_RegisteredSigningAlgSelectsTheJWT(t *testing.T) {
	t.Parallel()
	f := newUserInfoFixture(t)
	f.putUser(t, "user-1", map[string]any{"email": "alice@example.com"})
	for _, tc := range []struct{ alg, accept, want string }{
		{"ES256", "", "application/jwt"},
		{"ES256", "application/json", "application/jwt"},
		{"none", "", "application/json"},
		{"none", "application/jwt", "application/jwt"},
		{"", "", "application/json"},
	} {
		id := "client-" + tc.alg + strings.ReplaceAll(tc.accept, "/", "-")
		f.putClient(t, &store.Client{ID: id, UserInfoSignedResponseAlg: tc.alg})
		req := f.newGet(t, f.signAccessToken(t, func(c *tokens.AccessTokenClaims) { c.ClientID = id }))
		if tc.accept != "" {
			req.Header.Set("Accept", tc.accept)
		}
		resp := f.doRequest(t, req)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if got := resp.Header.Get("Content-Type"); resp.StatusCode != http.StatusOK || !strings.HasPrefix(got, tc.want) {
			t.Errorf("alg %q Accept %q: %d %q, want 200 %s", tc.alg, tc.accept, resp.StatusCode, got, tc.want)
			continue
		}
		if tc.want != "application/jwt" {
			continue
		}
		parsed, err := jwt.ParseSigned(string(body), []josev4.SignatureAlgorithm{josev4.ES256})
		if err != nil {
			t.Fatalf("ParseSigned: %v", err)
		}
		claims := map[string]any{}
		if err := parsed.Claims(f.signer.Signer.Public(), &claims); err != nil {
			t.Fatalf("verify: %v", err)
		}
		if claims["sub"] != "user-1" || claims["aud"] != id {
			t.Errorf("alg %q: sub=%v aud=%v, want user-1 and %s", tc.alg, claims["sub"], claims["aud"], id)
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
