package scenarios_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// looseIDStore finds a client the way a database column with a
// case-insensitive, space-padded collation does.
type looseIDStore struct {
	*inmem.Store
	ids *sync.Map // the folded form of each registered ID to the ID
}

func newLooseIDStore() looseIDStore { return looseIDStore{Store: inmem.New(), ids: &sync.Map{}} }

func foldID(id string) string { return strings.ToLower(strings.TrimRight(id, " ")) }

// stored returns the registered ID that id matches, or id when none does.
func (s looseIDStore) stored(id string) string {
	if known, ok := s.ids.Load(foldID(id)); ok {
		id, _ = known.(string)
	}
	return id
}

func (s looseIDStore) RegisterClient(ctx context.Context, c *store.Client) error {
	if err := s.Store.RegisterClient(ctx, c); err != nil {
		return err
	}
	s.ids.Store(foldID(c.ID), c.ID)
	return nil
}

func (s looseIDStore) GetClient(ctx context.Context, id string) (*store.Client, error) {
	return s.Store.GetClient(ctx, s.stored(id))
}

func (s looseIDStore) Clients() store.ClientStore { return s }

func (s looseIDStore) RegistrationAccessTokens() store.RegistrationAccessTokenStore {
	return looseTokenStore{RegistrationAccessTokenStore: s.Store.RegistrationAccessTokens(), ids: s}
}

type looseTokenStore struct {
	store.RegistrationAccessTokenStore
	ids looseIDStore
}

func (s looseTokenStore) GetByClientID(ctx context.Context, id string) (*store.RegistrationAccessToken, error) {
	return s.RegistrationAccessTokenStore.GetByClientID(ctx, s.ids.stored(id))
}

// TestClientLookup_RecordForAnotherIDIsNoClient pins that a stored client
// answers only to its exact client_id, whatever the store returns.
func TestClientLookup_RecordForAnotherIDIsNoClient(t *testing.T) {
	t.Parallel()
	const clientID, callback, plaintext = "rp-exact", "https://rp.testkit.invalid/callback", "rp-exact-value"
	hash, err := op.HashClientSecret(plaintext)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	backing := newLooseIDStore()
	backing.PutUser(t.Context(), &store.User{Subject: scenariokit.DefaultSubject})
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithStore(backing), op.WithUserStore(backing.Users()),
		op.WithDynamicRegistration(op.DynamicRegistration{}),
	))
	if err := backing.RegisterClient(t.Context(), &store.Client{
		ID: clientID, SecretHash: hash, RedirectURIs: []string{callback},
		Scopes: []string{"openid"}, TokenEndpointAuthMethod: op.AuthClientSecretBasic.String(),
		GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
		Source: store.ClientSourceStatic,
	}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}

	pkce := scenariokit.NewPKCEPair("")
	params := scenariokit.AuthorizeParams{ClientID: clientID, RedirectURI: callback, Scope: "openid", PKCE: pkce}
	exchange := func(tb testing.TB, code, id string) scenariokit.TokenResponse {
		tb.Helper()
		return scenariokit.ExchangeCode(tb, tk, scenariokit.ExchangeCodeRequest{
			Code: code, RedirectURI: callback, Verifier: pkce.Verifier, ClientID: id, ClientSecret: plaintext,
		})
	}

	for name, id := range map[string]string{"trailing space": clientID + " ", "other case": strings.ToUpper(clientID)} {
		t.Run("authorize/"+name, func(t *testing.T) {
			t.Parallel()
			asked := params
			asked.ClientID = id
			resp := getNoRedirect(t, tk, "/oidc/auth?"+asked.Values().Encode())
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("client_id %q: status %d, want 400", id, resp.StatusCode)
			}
		})
		t.Run("token/"+name, func(t *testing.T) {
			t.Parallel()
			flow := scenariokit.RunCodeFlow(t, tk, "", params)
			got := exchange(t, flow.Code, id)
			if got.StatusCode != http.StatusUnauthorized || got.Raw["error"] != "invalid_client" {
				t.Errorf("client_id %q authenticated: status %d, body %v; want 401 invalid_client", id, got.StatusCode, got.Raw)
			}
		})
	}

	managed := rmRegisterClient(t, tk, nil)
	for name, id := range map[string]string{"trailing space": managed.clientID + "%20", "other case": strings.ToUpper(managed.clientID)} {
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
			t.Run("registration management/"+method+"/"+name, func(t *testing.T) {
				t.Parallel()
				var body any
				if method == http.MethodPut {
					// The real client_id, so that only the path is at fault.
					body = map[string]any{"client_id": managed.clientID, "redirect_uris": []string{callback}}
				}
				resp := rmManage(t, tk, method, tk.Server.URL+"/oidc/register/"+id, managed.registrationAccessToken, body)
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusUnauthorized {
					t.Errorf("client_id %q was managed with the token of %q: status %d, want 401", id, managed.clientID, resp.StatusCode)
				}
			})
		}
	}
}

// getNoRedirect sends one GET without following the redirect.
func getNoRedirect(tb testing.TB, tk *testkit.Provider, target string) *http.Response {
	tb.Helper()
	req, err := http.NewRequestWithContext(tb.Context(), http.MethodGet, tk.Server.URL+target, http.NoBody)
	if err != nil {
		tb.Fatalf("build GET %s: %v", target, err)
	}
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		tb.Fatalf("GET %s: %v", target, err)
	}
	_ = resp.Body.Close()
	return resp
}
