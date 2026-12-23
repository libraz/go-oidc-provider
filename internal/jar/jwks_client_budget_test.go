package jar_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/jar"
	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestDefaultResolver_DocumentClientsHaveTheirOwnBudget stalls as many
// jwks_uri loads as clients known only by their metadata document may hold:
// one more is refused, and a registered client still gets its keys.
//
//nolint:paralleltest // holds slots of the process-wide gate.
func TestDefaultResolver_DocumentClientsHaveTheirOwnBudget(t *testing.T) {
	var arrived atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/registered" {
			arrived.Add(1)
			<-release
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer srv.Close()
	defer close(release)

	resolver := jar.NewDefaultResolver(fakeClock{now: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}, jar.AllowPrivateNetwork())
	document := func(path string) *store.Client {
		return &store.Client{Source: store.ClientSourceMetadataDocument, JWKsURI: srv.URL + path}
	}
	for i := range remotecache.UnregisteredMaxInflight {
		go func() { _, _ = resolver.Resolve(context.Background(), document(fmt.Sprintf("/%d", i))) }()
	}
	for end := time.Now().Add(4 * time.Second); arrived.Load() < remotecache.UnregisteredMaxInflight; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("stalled loads=%d want %d", arrived.Load(), remotecache.UnregisteredMaxInflight)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	registered := &store.Client{Source: store.ClientSourceStatic, JWKsURI: srv.URL + "/registered"}
	for name, tc := range map[string]struct {
		client *store.Client
		want   error
	}{
		"document client over the budget": {document("/one-more"), remotecache.ErrOverloaded},
		"registered client":               {registered, nil},
	} {
		if _, err := resolver.Resolve(ctx, tc.client); !errors.Is(err, tc.want) {
			t.Errorf("%s, Resolve: err=%v want %v", name, err, tc.want)
		}
		if _, err := resolver.ResolveFresh(ctx, tc.client); !errors.Is(err, tc.want) {
			t.Errorf("%s, ResolveFresh: err=%v want %v", name, err, tc.want)
		}
	}
}
