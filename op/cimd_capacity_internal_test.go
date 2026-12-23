package op

import (
	"context"
	"errors"
	"fmt"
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

	docs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"client_id":"http://%s%s","client_name":"c","redirect_uris":["https://rp.example.com/cb"],`+
			`"token_endpoint_auth_method":"none","sector_identifier_uri":"https://%s/sector.json"}`,
			r.Host, r.URL.Path, sectorHost.Addr())
	}))
	t.Cleanup(docs.Close)

	cfg := &config{
		store:                     inmem.New(),
		cimd:                      &ClientIDMetadataDocuments{},
		allowPrivateNetworkCIMD:   true,
		allowPrivateNetworkSector: true,
	}
	buildClientStore(cfg, scoperegistry.New(nil))

	gate := remotecache.SharedLoadGate(cimd.MaxInflight)
	var held []func()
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

	if _, err := cfg.clientStore().GetClient(context.Background(), docs.URL+"/client.json"); !errors.Is(err, cimd.ErrUnavailable) {
		t.Errorf("GetClient with one slot left = %v, want %v", err, cimd.ErrUnavailable)
	}
	if n := dialed.Load(); n != 0 {
		t.Errorf("sector host dialed %d times beyond the document budget, want 0", n)
	}

	// With slots free the same document does reach its sector host, which
	// closes the connection.
	free()
	if _, err := cfg.clientStore().GetClient(context.Background(), docs.URL+"/client.json"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetClient with free slots = %v, want %v", err, store.ErrNotFound)
	}
	if dialed.Load() == 0 {
		t.Error("the sector fetch was never reached: the case above proves nothing")
	}
}
