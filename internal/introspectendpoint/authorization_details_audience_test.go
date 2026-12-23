package introspectendpoint_test

import (
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestHandler_AuthorizationDetailsFilteredToTokenAudience pins that the echo
// filters what the token itself holds: a token issued with the full granted
// set still discloses only the elements located at its audience (RFC 9396
// §9.2).
func TestHandler_AuthorizationDetailsFilteredToTokenAudience(t *testing.T) {
	t.Parallel()
	const resA, resB = "https://api.example.com/a", "https://api.example.com/b"
	details := func() []map[string]any {
		return []map[string]any{
			{"type": "payment", "locations": []any{resA}},
			{"type": "payment", "locations": []any{resB}, "iban": "b-only"},
		}
	}
	for _, name := range []string{"jwt", "opaque"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			client, secret := f.confidentialClient(t, "client-located-"+name)
			tok := "opaque-located-token"
			if name == "jwt" {
				tok = f.signAccessToken(t, func(c *tokens.AccessTokenClaims) {
					c.ClientID = client.ID
					c.Audience = []string{resA}
					c.AuthorizationDetails = details()
				})
			} else {
				f.saveOpaqueAccessToken(t, &store.OpaqueAccessToken{
					ID:                    tok,
					Subject:               client.ID,
					ClientID:              client.ID,
					Audience:              resA,
					AuthorizationDetails:  details(),
					AuthorizationRecorded: true,
					IssuedAt:              f.clock.now,
					ExpiresAt:             f.clock.now.Add(time.Hour),
				})
			}
			resp := f.post(t, url.Values{"token": {tok}}, client.ID, secret)
			defer func() { _ = resp.Body.Close() }()
			body := decodeJSON(t, resp)
			got, _ := body["authorization_details"].([]any)
			if body["active"] != true || len(got) != 1 {
				t.Fatalf("body=%v want active with one element", body)
			}
			if el, _ := got[0].(map[string]any); el["iban"] != nil {
				t.Errorf("element %v is located at %s, token audience is %s", el, resB, resA)
			}
		})
	}
}
