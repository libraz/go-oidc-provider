//nolint:testpackage // white-box: shares the package's harness.
package cimd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/internal/rpjwks"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestDocumentClientKeys_StalledLoadsLeaveCapacity resolves documents at once
// and stalls the jwks_uri each one names: the key loads of document clients
// must stay inside the documents' budget, on the first load and on the
// refetch a rotated key triggers.
//
//nolint:paralleltest // fills the process-wide load gate.
func TestDocumentClientKeys_StalledLoadsLeaveCapacity(t *testing.T) {
	type load = func(*clientauth.StoreJWKSResolver, context.Context, string) (*josev4.JSONWebKeySet, error)
	for name, resolve := range map[string]load{
		"first load": (*clientauth.StoreJWKSResolver).JWKS,
		"refetch":    (*clientauth.StoreJWKSResolver).RefreshJWKS,
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(func() { awaitIdle(t) })
			docs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{}`)
			}))
			t.Cleanup(docs.Close)
			stall := &stalledTransport{release: make(chan struct{})}
			t.Cleanup(func() { close(stall.release) })
			h := newHarness(t, func(cfg *Config) {
				cfg.Validate = func(_ []byte, url string) (*store.Client, error) {
					return &store.Client{ID: url, JWKsURI: "https://127.0.0.1/" + path.Base(url)}, nil
				}
			})
			keys, err := clientauth.NewStoreJWKSResolver(h.store)
			if err != nil {
				t.Fatalf("NewStoreJWKSResolver: %v", err)
			}
			keys.SetURLFetcher(rpjwks.New(rpjwks.Config{AllowPrivateNetwork: true, BaseTransport: stall}))

			const callers = 2 * remotecache.DefaultMaxInflight
			ids := make([]string, callers)
			for i := range ids {
				ids[i] = fmt.Sprintf("%s/c%d", docs.URL, i)
				if _, err := h.store.GetClient(context.Background(), ids[i]); err != nil {
					t.Fatalf("GetClient: %v", err)
				}
			}
			var refused atomic.Int32
			var wg sync.WaitGroup
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(func() { cancel(); wg.Wait() })
			for _, id := range ids {
				wg.Go(func() {
					if _, err := resolve(keys, ctx, id); errors.Is(err, rpjwks.ErrOverloaded) {
						refused.Add(1)
					}
				})
			}
			for range 500 {
				if int(refused.Load()+stall.arrived.Load()) >= callers {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if n := stall.arrived.Load(); n == 0 || int(refused.Load()+n) < callers {
				t.Fatalf("refused=%d stalled=%d, want %d in total and some stalled", refused.Load(), n, callers)
			}
			requireRegisteredCapacity(t)
		})
	}
}
