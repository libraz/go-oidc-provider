package op

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/cimd"
	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/internal/scoperegistry"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestCIMD_SectorFetchDrawsOnDocumentBudget leaves one load slot to client ID
// metadata documents. The document takes it, so the sector_identifier_uri its
// validation reads must be refused instead of taking a slot kept for
// registered clients.
//
//nolint:paralleltest // fills a process-wide load budget.
func TestCIMD_SectorFetchDrawsOnDocumentBudget(t *testing.T) {
	sectorHost, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sectorHost.Close() })
	var dialed atomic.Int32
	go func() {
		for {
			conn, err := sectorHost.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			_ = conn.Close()
		}
	}()

	var clientID string
	docs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":                  clientID,
			"client_name":                "c",
			"redirect_uris":              []string{"https://rp.example.com/cb"},
			"token_endpoint_auth_method": "none",
			"sector_identifier_uri":      "https://" + sectorHost.Addr().String() + "/sector.json",
		})
	}))
	t.Cleanup(docs.Close)
	clientID = docs.URL + "/client.json"

	cfg := &config{
		store:                     inmem.New(),
		cimd:                      &ClientIDMetadataDocuments{},
		allowPrivateNetworkCIMD:   true,
		allowPrivateNetworkSector: true,
	}
	buildClientStore(cfg, scoperegistry.New(nil))

	gate := remotecache.SharedLoadGate(cimd.MaxInflight)
	held := make([]func(), 0, cimd.MaxInflight-1)
	free := func() {
		for _, release := range held {
			release()
		}
		held = nil
	}
	defer free()
	for range cimd.MaxInflight - 1 {
		release, err := gate.Acquire(context.Background())
		if err != nil {
			t.Fatalf("take a document slot: %v", err)
		}
		held = append(held, release)
	}

	if _, err := cfg.clientStore().GetClient(context.Background(), clientID); !errors.Is(err, cimd.ErrUnavailable) {
		t.Errorf("GetClient with one slot left = %v, want %v", err, cimd.ErrUnavailable)
	}
	if n := dialed.Load(); n != 0 {
		t.Errorf("sector host dialed %d times beyond the document budget, want 0", n)
	}

	// With slots free the same document does reach its sector host, which
	// closes the connection.
	free()
	if _, err := cfg.clientStore().GetClient(context.Background(), clientID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetClient with free slots = %v, want %v", err, store.ErrNotFound)
	}
	if dialed.Load() == 0 {
		t.Error("the sector fetch was never reached: the case above proves nothing")
	}
}
