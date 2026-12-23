package scenarios_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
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

// TestClientLookup_NilRecordRefusesRegistrationToken pins that the
// registration access token of a deleted client is refused when the store
// answers the client with a nil record and no error.
func TestClientLookup_NilRecordRefusesRegistrationToken(t *testing.T) {
	t.Parallel()
	backing := nilRecordStore{inmem.New()}
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithStore(backing), op.WithUserStore(backing.Users()),
		op.WithDynamicRegistration(op.DynamicRegistration{}),
	))
	managed := rmRegisterClient(t, tk, nil)
	if err := backing.DeleteClient(t.Context(), managed.clientID); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	resp := rmManage(t, tk, http.MethodGet, tk.Server.URL+"/oidc/register/"+managed.clientID, managed.registrationAccessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status %d, want 401", resp.StatusCode)
	}
}
