package op

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/revocation"
	"github.com/libraz/go-oidc-provider/internal/tokens"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// nilRecordStore answers a missing client with neither a record nor an error.
type nilRecordStore struct{ *inmem.Store }

func (s nilRecordStore) GetClient(ctx context.Context, id string) (*store.Client, error) {
	c, err := s.Store.GetClient(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil //nolint:nilnil // the contract violation under test
	}
	return c, err
}

func (s nilRecordStore) Clients() store.ClientStore { return s }

// TestClientLookup_NilRecordIsNoClient pins that a store answering a missing
// client with a nil record and no error is read as [store.ErrNotFound]: a seed
// inserts the client, and what the client left behind is refused.
func TestClientLookup_NilRecordIsNoClient(t *testing.T) {
	t.Parallel()
	seed := PublicClient{ID: "gone", RedirectURIs: []string{"https://rp.example.com/cb"}}

	t.Run("lookup", func(t *testing.T) {
		t.Parallel()
		st := nilRecordStore{inmem.New()}
		registry, ok := resolveClientRegistry(st)
		if !ok {
			t.Fatal("no registry")
		}
		for name, clients := range map[string]store.ClientStore{"store": exactClientStore{st}, "registry": registry} {
			if c, err := clients.GetClient(t.Context(), "gone"); c != nil || !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s: client = %v, err = %v, want ErrNotFound", name, c, err)
			}
		}
	})
	t.Run("seed", func(t *testing.T) {
		t.Parallel()
		st := nilRecordStore{inmem.New()}
		reconciler, err := resolveStaticClientReconciler(st)
		if err != nil {
			t.Fatal(err)
		}
		got, err := normalizeStaticClientSeed(t.Context(), &config{}, reconciler, store.Client{ID: "gone"})
		if err != nil || got == nil || got.ID != "gone" {
			t.Errorf("client = %v, err = %v, want the seed to insert", got, err)
		}
	})
	t.Run("sync", func(t *testing.T) {
		t.Parallel()
		st := nilRecordStore{inmem.New()}
		if _, err := SyncStaticClients(t.Context(), st, seed); err != nil {
			t.Fatalf("SyncStaticClients: %v", err)
		}
		if c, err := st.GetClient(t.Context(), "gone"); err != nil || c == nil {
			t.Errorf("client = %v, err = %v, want it inserted", c, err)
		}
	})
	t.Run("client keys", func(t *testing.T) {
		t.Parallel()
		resolver, err := clientauth.NewStoreJWKSResolver(exactClientStore{nilRecordStore{inmem.New()}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := resolver.JWKS(t.Context(), "gone"); !errors.Is(err, clientauth.ErrJWKSNotConfigured) {
			t.Errorf("err = %v, want ErrJWKSNotConfigured", err)
		}
	})
	t.Run("JWT access token of a deleted client", func(t *testing.T) {
		t.Parallel()
		revoked, resolved := revocation.JWTAccessTokenRevoked(t.Context(), revocation.JWTRevocationOpts{
			RevocationStrategy: store.RevocationStrategyGrantTombstone,
			Clients:            exactClientStore{nilRecordStore{inmem.New()}},
		}, &tokens.AccessTokenClaims{ClientID: "gone"})
		if !revoked || !resolved {
			t.Errorf("revoked = %t, resolved = %t, want both", revoked, resolved)
		}
	})
}
