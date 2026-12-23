package scenarios_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// tokenLookupStore counts the lookups of presented tokens.
type tokenLookupStore struct {
	*inmem.Store
	finds *atomic.Int32
}

func (s tokenLookupStore) RefreshTokens() store.RefreshTokenStore {
	inner := s.Store.RefreshTokens()
	retry, _ := inner.(store.RefreshRetryResponseStore)
	return countedRefreshTokens{inner, retry, s.finds}
}

func (s tokenLookupStore) OpaqueAccessTokens() store.OpaqueAccessTokenStore {
	return countedOpaqueTokens{s.Store.OpaqueAccessTokens(), s.finds}
}

type countedRefreshTokens struct {
	store.RefreshTokenStore
	store.RefreshRetryResponseStore
	finds *atomic.Int32
}

func (s countedRefreshTokens) Find(ctx context.Context, id string) (*store.RefreshToken, error) {
	s.finds.Add(1)
	return s.RefreshTokenStore.Find(ctx, id)
}

type countedOpaqueTokens struct {
	store.OpaqueAccessTokenStore
	finds *atomic.Int32
}

func (s countedOpaqueTokens) Find(ctx context.Context, id string) (*store.OpaqueAccessToken, error) {
	s.finds.Add(1)
	return s.OpaqueAccessTokenStore.Find(ctx, id)
}

// TestPresentedToken_NoTextIsUnknownWithoutLookup: a token that is not valid
// UTF-8 or holds NUL gets the answer for an unknown one, and no store is asked.
func TestPresentedToken_NoTextIsUnknownWithoutLookup(t *testing.T) {
	t.Parallel()

	hash, err := op.HashClientSecret(rarSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	backing := tokenLookupStore{Store: inmem.New(), finds: &atomic.Int32{}}
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithStore(backing), op.WithUserStore(backing.Users()),
		op.WithFeature(feature.Introspect), op.WithFeature(feature.Revoke),
		op.WithAccessTokenFormat(op.AccessTokenFormatOpaque),
	))
	if err := backing.RegisterClient(t.Context(), &store.Client{
		ID: "rp", SecretHash: hash, TokenEndpointAuthMethod: op.AuthClientSecretBasic.String(),
		GrantTypes: []string{"client_credentials"}, Source: store.ClientSourceStatic,
	}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	send := func(path, token string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tk.Server.URL+path,
			strings.NewReader(url.Values{"token": {token}}.Encode()))
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("rp", rarSecret)
		if path == "/oidc/userinfo" {
			req.Body, req.ContentLength = http.NoBody, 0
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := tk.HTTPClient(nil).Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for path, status := range map[string]int{
		"/oidc/introspect": http.StatusOK, "/oidc/revoke": http.StatusOK, "/oidc/userinfo": http.StatusUnauthorized,
	} {
		for token, looksUp := range map[string]bool{"never-issued": true, "a\xff": false, "a\x00": false} {
			if path == "/oidc/userinfo" && strings.Contains(token, "\x00") {
				continue // no header field can hold it
			}
			backing.finds.Store(0)
			if got := send(path, token); got != status {
				t.Errorf("%s %q: status = %d, want %d", path, token, got, status)
			}
			if got := backing.finds.Load() > 0; got != looksUp {
				t.Errorf("%s %q: store asked = %v, want %v", path, token, got, looksUp)
			}
		}
	}
}
