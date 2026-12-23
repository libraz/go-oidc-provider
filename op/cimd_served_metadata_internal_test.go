package op

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestCIMD_DocumentIsHeldToWhatTheOPServes: a document is written for every
// OP, so a grant this one lacks is dropped; an algorithm of a feature that is
// off refuses the document.
func TestCIMD_DocumentIsHeldToWhatTheOPServes(t *testing.T) {
	t.Parallel()

	resolve := func(extra map[string]any) (*store.Client, error) {
		var clientID string
		docs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			doc := map[string]any{
				"client_id": clientID, "client_name": "c", "token_endpoint_auth_method": "none",
				"redirect_uris": []string{"https://rp.example.com/cb"},
				"grant_types":   []string{"authorization_code", "refresh_token"},
			}
			for member, value := range extra {
				doc[member] = value
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(doc)
		}))
		defer docs.Close()
		clientID = docs.URL + "/client.json"
		cfg := &config{
			store: inmem.New(), cimd: &ClientIDMetadataDocuments{}, allowPrivateNetworkCIMD: true,
			grants: []grant.Type{grant.AuthorizationCode},
		}
		buildClientStore(cfg, scoperegistry.New(nil))
		return cfg.clientStore().GetClient(context.Background(), clientID)
	}

	client, err := resolve(nil)
	if err != nil {
		t.Fatalf("document naming refresh_token: %v", err)
	}
	if !slices.Equal(client.GrantTypes, []string{"authorization_code"}) {
		t.Errorf("grant_types = %v, want refresh_token dropped", client.GrantTypes)
	}
	if _, err := resolve(map[string]any{"introspection_signed_response_alg": "ES256"}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("document asking for signed introspection responses: err = %v, want %v", err, store.ErrNotFound)
	}
}
