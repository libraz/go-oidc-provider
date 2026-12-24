package userinfo_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/internal/userinfo"
	"github.com/libraz/go-oidc-provider/op/store"
)

// oneGrant answers every lookup with the same grant.
type oneGrant struct {
	store.GrantStore
	grant *store.Grant
}

func (s oneGrant) Find(context.Context, string) (*store.Grant, error) { return s.grant, nil }

// TestHandler_GrantOfAnotherIDIsNotTheTokensGrant presents the token of user-1
// over a store that answers for its grant with the grant of user-2. It is read
// like a token whose grant is gone: user-1's claims, or none under a projector.
func TestHandler_GrantOfAnotherIDIsNotTheTokensGrant(t *testing.T) {
	t.Parallel()

	project := func(_ context.Context, raw string, _ *store.Client) (string, error) { return raw, nil }
	for name, tc := range map[string]struct {
		projector func(context.Context, string, *store.Client) (string, error)
		status    int
		email     any
	}{
		"public":   {nil, http.StatusOK, "one@example.com"},
		"pairwise": {project, http.StatusUnauthorized, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newUserInfoFixture(t)
			f.putUser(t, "user-1", map[string]any{"email": "one@example.com"})
			f.putUser(t, "user-2", map[string]any{"email": "two@example.com"})
			keySet, err := keys.NewSet([]keys.Entry{{KeyID: f.signer.KeyID, Signer: f.signer.Signer}})
			if err != nil {
				t.Fatalf("keys.NewSet: %v", err)
			}
			handler := userinfo.Handler(userinfo.HandlerDeps{
				Keys: keySet, Issuer: f.prov.Issuer, Clock: f.clock,
				Clients: f.prov.Store.Clients(), UserStore: f.prov.Store.Users(),
				Grants:           oneGrant{grant: &store.Grant{ID: "GRANT-1", Subject: "user-2", ClientID: fixtureClientID}},
				SubjectProjector: tc.projector,
			})
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, f.newGet(t, f.signAccessToken(t, func(*tokens.AccessTokenClaims) {})))
			resp := rec.Result()
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if tc.status == http.StatusOK {
				if got := decodeBody(t, resp)["email"]; got != tc.email {
					t.Errorf("email = %v, want %v", got, tc.email)
				}
			}
		})
	}
}
