package tokenendpoint_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// registerHook runs during, then fails the registration.
type registerHook struct {
	store.AccessTokenRegistry
	during func()
}

func (r registerHook) Register(context.Context, store.AccessTokenRecord) error {
	r.during()
	return errors.New("registry down")
}

// deleteHook runs during just before the record goes.
type deleteHook struct {
	store.GrantStore
	during func()
}

func (g deleteHook) Delete(ctx context.Context, id string) error {
	g.during()
	return g.GrantStore.Delete(ctx, id)
}

// A CIBA poll that fails takes back the grant it recorded. A prompt=none
// request can find that grant first and be issued a code under it.
func TestHandleCIBA_FailedPollLeavesNoRedeemableCode(t *testing.T) {
	t.Parallel()
	for _, moment := range []string{"while minting", "while deleting the grant"} {
		t.Run(moment, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newCIBAFixture(t)
			const (
				authReqID = "auth-req-silent-code"
				codeID    = "code-silent"
				redirect  = "https://rp.example/callback"
			)
			f.client.GrantTypes = append(f.client.GrantTypes, "authorization_code")
			f.client.RedirectURIs = []string{redirect}
			if err := f.store.UpdateClient(ctx, f.client); err != nil {
				t.Fatalf("UpdateClient: %v", err)
			}
			seedSubject(t, f.store, "user-42")
			f.seedCIBARequest(t, &store.CIBARequest{ID: authReqID, Scope: []string{"openid"}})
			if err := f.store.CIBARequests().Approve(ctx, authReqID, "user-42", "", time.Time{}); err != nil {
				t.Fatalf("Approve: %v", err)
			}

			verifier, challenge := pkcePair()
			issued := 0
			issueCode := func() {
				held, err := f.store.Grants().ListBySubject(ctx, "user-42")
				if err != nil || len(held) != 1 {
					t.Errorf("grants = %v, %v, want the one of the poll", held, err)
					return
				}
				issued++
				if err := f.store.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{
					ID: codeID, ClientID: f.client.ID, Subject: "user-42", GrantID: held[0].ID,
					RedirectURI: redirect, Scope: []string{"openid"},
					CodeChallenge: challenge, CodeChallengeMethod: "S256",
					CreatedAt: f.clock.now, ExpiresAt: f.clock.now.Add(time.Minute),
				}); err != nil {
					t.Errorf("Save code: %v", err)
				}
			}
			hook, idle := issueCode, func() {}
			minting, deleting := hook, idle
			if moment != "while minting" {
				minting, deleting = idle, hook
			}
			healthy := f.deps
			f.deps.RevocationStrategy = store.RevocationStrategyJTIRegistry
			f.deps.GrantRevocations = f.store.GrantRevocations()
			f.deps.AccessTokens = registerHook{f.store.AccessTokens(), minting}
			f.deps.Grants = deleteHook{f.store.Grants(), deleting}
			rec := f.post(t, url.Values{"grant_type": {"urn:openid:params:grant-type:ciba"}, "auth_req_id": {authReqID}})
			if rec.Code != http.StatusInternalServerError || issued != 1 {
				t.Fatalf("poll = %d with %d codes issued, want 500 with one; body=%s", rec.Code, issued, rec.Body.String())
			}
			if held, err := f.store.Grants().ListBySubject(ctx, "user-42"); err != nil || len(held) != 0 {
				t.Errorf("grants after the poll = %v, %v, want none", held, err)
			}

			healthy.GrantRevocations = f.store.GrantRevocations()
			f.deps = healthy
			rec = f.post(t, url.Values{
				"grant_type": {"authorization_code"}, "code": {codeID},
				"redirect_uri": {redirect}, "code_verifier": {verifier},
			})
			if rec.Code != http.StatusBadRequest || cibaDecodeError(t, rec.Body.Bytes()) != "invalid_grant" {
				t.Errorf("redemption = %d %s, want 400 invalid_grant", rec.Code, rec.Body.String())
			}
		})
	}
}
