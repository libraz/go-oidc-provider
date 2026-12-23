package rpjwks

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestForClient_DocumentClientsLeaveSlotsForRegistered stalls as many
// jwks_uri loads as clients known only by their metadata document may hold,
// one of them on a registered client's own URL.
//
//nolint:paralleltest // holds slots of the process-wide gate.
func TestForClient_DocumentClientsLeaveSlotsForRegistered(t *testing.T) {
	var arrived atomic.Int32
	release := make(chan struct{})
	keys := jwksHandler("", "", &atomic.Int32{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/registered" || arrived.Load() == 0 {
			arrived.Add(1)
			<-release
			return
		}
		keys.ServeHTTP(w, r)
	}))
	defer srv.Close()
	defer close(release)

	// The fetcher's own limit equals the document budget and must not join it.
	f := New(Config{FetchError: errSentinel, AllowPrivateNetwork: true, MaxInflight: remotecache.UnregisteredMaxInflight})
	document := f.ForClient(&store.Client{Source: store.ClientSourceMetadataDocument})
	registered := f.ForClient(&store.Client{Source: store.ClientSourceStatic, JWKsURI: srv.URL + "/registered"})
	stalled := func(want int32) {
		t.Helper()
		for end := time.Now().Add(4 * time.Second); arrived.Load() < want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("stalled loads=%d want %d", arrived.Load(), want)
			}
		}
	}

	go func() { _, _ = document.Fetch(context.Background(), srv.URL+"/registered") }()
	stalled(1)
	for i := range remotecache.UnregisteredMaxInflight - 1 {
		go func() { _, _ = document.Fetch(context.Background(), fmt.Sprintf("%s/%d", srv.URL, i)) }()
	}
	stalled(remotecache.UnregisteredMaxInflight)

	var transient *TransientError
	if _, err := document.Fetch(context.Background(), srv.URL+"/one-more"); !errors.Is(err, ErrOverloaded) || !errors.As(err, &transient) {
		t.Errorf("document client over its budget: err=%v want a transient overload", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for name, fetch := range map[string]func() error{
		"Fetch":      func() error { _, err := registered.Fetch(ctx, srv.URL+"/registered"); return err },
		"FetchFresh": func() error { _, err := registered.FetchFresh(ctx, srv.URL+"/registered"); return err },
		"Resolve":    func() error { _, err := registered.Resolve(ctx, nil, srv.URL+"/registered"); return err },
	} {
		if err := fetch(); err != nil {
			t.Errorf("registered client, %s: %v", name, err)
		}
	}
}

// TestForClient_SharesTheCache confirms the budget does not split the cache.
func TestForClient_SharesTheCache(t *testing.T) {
	t.Parallel()

	hits := &atomic.Int32{}
	srv := httptest.NewServer(jwksHandler("", "", hits))
	defer srv.Close()
	f := New(Config{FetchError: errSentinel, AllowPrivateNetwork: true})
	for _, source := range []store.ClientSource{store.ClientSourceStatic, store.ClientSourceMetadataDocument, ""} {
		if _, err := f.ForClient(&store.Client{Source: source}).Fetch(context.Background(), srv.URL); err != nil {
			t.Fatalf("source %q: %v", source, err)
		}
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("round-trips=%d want 1", got)
	}
}
