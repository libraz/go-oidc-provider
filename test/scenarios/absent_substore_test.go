package scenarios_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// partialStore returns a typed nil for each substore named in unset, the way
// a backend whose accessor returns an unset pointer field does.
type partialStore struct {
	store.Store
	unset map[string]bool
}

func (s partialStore) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	if s.unset["OpaqueAccessTokens"] {
		return (*struct{ store.OpaqueAccessTokenStore })(nil)
	}
	return s.Store.OpaqueAccessTokens()
}

func (s partialStore) GrantRevocations() store.GrantRevocationStore {
	if s.unset["GrantRevocations"] {
		return (*struct{ store.GrantRevocationStore })(nil)
	}
	return s.Store.GrantRevocations()
}

func (s partialStore) AccessTokens() store.AccessTokenRegistry {
	if s.unset["AccessTokens"] {
		return (*struct{ store.AccessTokenRegistry })(nil)
	}
	return s.Store.AccessTokens()
}

func (s partialStore) InitialAccessTokens() store.InitialAccessTokenStore {
	if s.unset["InitialAccessTokens"] {
		return (*struct{ store.InitialAccessTokenStore })(nil)
	}
	return s.Store.InitialAccessTokens()
}

func (s partialStore) RegistrationAccessTokens() store.RegistrationAccessTokenStore {
	if s.unset["RegistrationAccessTokens"] {
		return (*struct {
			store.RegistrationAccessTokenStore
		})(nil)
	}
	return s.Store.RegistrationAccessTokens()
}

func (s partialStore) Metadata() store.MetadataStore {
	if s.unset["Metadata"] {
		return (*struct{ store.MetadataStore })(nil)
	}
	return s.Store.Metadata()
}

func (s partialStore) DeviceCodes() store.DeviceCodeStore {
	if s.unset["DeviceCodes"] {
		return (*struct{ store.DeviceCodeStore })(nil)
	}
	return s.Store.DeviceCodes()
}

func (s partialStore) CIBARequests() store.CIBARequestStore {
	if s.unset["CIBARequests"] {
		return (*struct{ store.CIBARequestStore })(nil)
	}
	return s.Store.CIBARequests()
}

func (s partialStore) BeginTx(ctx context.Context) (store.Tx, error) {
	tx, err := s.Store.(store.Transactional).BeginTx(ctx)
	return partialTx{Tx: tx, unset: s.unset}, err
}

type partialTx struct {
	store.Tx
	unset map[string]bool
}

func (s partialTx) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	if s.unset["OpaqueAccessTokens"] {
		return (*struct{ store.OpaqueAccessTokenStore })(nil)
	}
	return s.Tx.OpaqueAccessTokens()
}

func (s partialTx) GrantRevocations() store.GrantRevocationStore {
	if s.unset["GrantRevocations"] {
		return (*struct{ store.GrantRevocationStore })(nil)
	}
	return s.Tx.GrantRevocations()
}

func (s partialTx) AccessTokens() store.AccessTokenRegistry {
	if s.unset["AccessTokens"] {
		return (*struct{ store.AccessTokenRegistry })(nil)
	}
	return s.Tx.AccessTokens()
}

// TestTypedNilOptionalSubstoreReadsAsAbsent drives a provider whose store
// returns a typed nil for a substore the configuration does not need.
func TestTypedNilOptionalSubstoreReadsAsAbsent(t *testing.T) {
	t.Parallel()
	const clientID, secret, callback = "rp-typed-nil", "rp-typed-nil-secret", "https://rp.testkit.invalid/callback" //nolint:gosec // test fixture: not a real credential.
	hash, err := op.HashClientSecret(secret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	optional := []string{
		"OpaqueAccessTokens", "GrantRevocations", "AccessTokens", "InitialAccessTokens",
		"RegistrationAccessTokens", "Metadata", "DeviceCodes", "CIBARequests",
	}
	type absentCase struct {
		name     string
		unset    map[string]bool
		strategy op.AccessTokenRevocationStrategy
	}
	var cases []absentCase
	for _, s := range []struct {
		name     string
		strategy op.AccessTokenRevocationStrategy
		requires string
	}{
		{"tombstone", op.RevocationStrategyGrantTombstone, "GrantRevocations"},
		{"registry", op.RevocationStrategyJTIRegistry, "AccessTokens"},
		{"none", op.RevocationStrategyNone, ""},
	} {
		all := map[string]bool{}
		for _, name := range optional {
			if name == s.requires {
				continue
			}
			all[name] = true
			cases = append(cases, absentCase{s.name + "/" + name, map[string]bool{name: true}, s.strategy})
		}
		cases = append(cases, absentCase{s.name + "/every optional substore", all, s.strategy})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			backing := inmem.New()
			backing.PutUser(t.Context(), &store.User{Subject: scenariokit.DefaultSubject})
			tk := testkit.NewProvider(t, testkit.WithOptions(
				op.WithStore(partialStore{Store: backing, unset: tc.unset}), op.WithFeature(feature.Introspect), op.WithFeature(feature.Revoke),
				op.WithAccessTokenRevocationStrategy(tc.strategy),
			))
			tk.Store = backing
			tk.RegisterClient(t, testkit.ClientFixture{
				ID: clientID, SecretHash: hash, RedirectURIs: []string{callback},
				Scopes: []string{"openid", "offline_access"}, TokenEndpointAuthMethod: "client_secret_basic",
				GrantTypes: []string{"authorization_code", "refresh_token"},
			})
			pkce := scenariokit.NewPKCEPair("")
			flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
				ClientID: clientID, RedirectURI: callback, Scope: "openid offline_access", PKCE: pkce,
			})
			tok := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
				Code: flow.Code, RedirectURI: callback, Verifier: pkce.Verifier, ClientID: clientID, ClientSecret: secret,
			})
			if tok.StatusCode != http.StatusOK {
				t.Fatalf("code exchange status=%d body=%v", tok.StatusCode, tok.Raw)
			}
			if status, _, challenge := getUserInfo(t, tk, tok.AccessToken); status != http.StatusOK {
				t.Errorf("userinfo status=%d challenge=%q", status, challenge)
			}
			if status, body := postIntrospect(t, tk, tok.AccessToken, clientID, secret); status != http.StatusOK || body["active"] != true {
				t.Errorf("introspect status=%d body=%v", status, body)
			}
			if got := postRefreshToken(t, tk, tok.RefreshToken, clientID, secret); got.StatusCode != http.StatusOK {
				t.Errorf("refresh status=%d body=%v", got.StatusCode, got.Raw)
			}
			if status := postRevoke(t, tk, tok.AccessToken, clientID, secret); status != http.StatusOK {
				t.Errorf("revoke status=%d", status)
			}
		})
	}
}
