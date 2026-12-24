package scenarios_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// sweptStore runs hook once, right after the first refresh sweep of a
// teardown: the grant record is still there.
type sweptStore struct {
	*inmem.Store
	hook *func()
}

func (s sweptStore) RefreshTokens() store.RefreshTokenStore {
	in := s.Store.RefreshTokens()
	return sweptTokens{in, in.(store.RefreshRetryResponseStore), s.hook}
}

type sweptTokens struct {
	store.RefreshTokenStore
	store.RefreshRetryResponseStore
	hook *func()
}

func (s sweptTokens) RevokeByGrant(ctx context.Context, id string) error {
	err := s.RefreshTokenStore.RevokeByGrant(ctx, id)
	if hook := *s.hook; hook != nil {
		*s.hook = nil
		hook()
	}
	return err
}

// TestRevokeSubject_CodeIssuedWhileItRuns signs the user in to the client while
// RevokeSubject works on their grant. The code is issued under that grant, and
// no credential of it may outlive the call.
func TestRevokeSubject_CodeIssuedWhileItRuns(t *testing.T) {
	t.Parallel()
	for name, redeemDuring := range map[string]bool{
		"redeemed during the revocation": true,
		"redeemed after the revocation":  false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			// Far from the wall clock, which must not stamp the revocation.
			clock := newAdvanceableClock(time.Date(2099, 11, 1, 12, 0, 0, 0, time.UTC))
			mem := inmem.New(inmem.WithClock(clock))
			mem.PutUser(ctx, &store.User{Subject: scenariokit.DefaultSubject})
			var hook func()
			tk := testkit.NewProvider(t, testkit.WithClock(clock), testkit.WithOptions(
				op.WithStore(sweptStore{mem, &hook}), op.WithUserStore(mem.Users()), op.WithFeature(feature.Introspect),
			))
			tk.Store = mem
			hash, err := op.HashClientSecret(sdSecret)
			if err != nil {
				t.Fatalf("HashClientSecret: %v", err)
			}
			tk.RegisterClient(t, testkit.ClientFixture{
				ID: sdClientID, SecretHash: hash, RedirectURIs: []string{sdCallback},
				Scopes: []string{"openid", "profile", "offline_access"}, TokenEndpointAuthMethod: "client_secret_basic",
			})
			env := &sdCodeEnv{tk: tk}
			before, err := mem.RefreshTokens().Find(ctx, env.issue(t).RefreshToken)
			if err != nil {
				t.Fatalf("RefreshTokens.Find: %v", err)
			}

			var code, verifier string
			var tok scenariokit.TokenResponse
			hook = func() {
				clock.Advance(time.Second)
				code, verifier = env.code(t)
				clock.Advance(time.Second)
				if redeemDuring {
					tok = env.exchange(t, code, verifier)
				}
			}
			if err := tk.OP.RevokeSubject(ctx, scenariokit.DefaultSubject); err != nil {
				t.Fatalf("RevokeSubject: %v", err)
			}
			if code == "" {
				t.Fatal("no code was issued during the revocation")
			}
			clock.Advance(time.Second)
			if !redeemDuring {
				tok = env.exchange(t, code, verifier)
				sdExpectInvalidGrant(t, "authorization_code", tok.StatusCode, tok.Raw)
				return
			}
			if tok.StatusCode != http.StatusOK || tok.RefreshToken == "" {
				t.Fatalf("exchange during the revocation: %d %v", tok.StatusCode, tok.Raw)
			}
			during, err := mem.RefreshTokens().Find(ctx, tok.RefreshToken)
			if err != nil {
				t.Fatalf("RefreshTokens.Find: %v", err)
			}
			if during.GrantID != before.GrantID {
				t.Fatalf("the code was issued under grant %q, want the revoked %q", during.GrantID, before.GrantID)
			}
			sdExpectInactive(t, tk, tok.AccessToken, sdClientID, sdSecret)
			sdExpectInactive(t, tk, tok.RefreshToken, sdClientID, sdSecret)
			status, body := sdRefresh(t, tk, tok.RefreshToken, sdClientID, sdSecret)
			sdExpectInvalidGrant(t, "refresh", status, body)
		})
	}
}
