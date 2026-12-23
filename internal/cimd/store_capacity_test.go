//nolint:testpackage // white-box: shares the package's harness.
package cimd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/internal/sector"
	"github.com/libraz/go-oidc-provider/op/store"
)

// awaitIdle returns once every load slot is free: a load outlives the caller
// that gave up on it, and the next test needs the process-wide gate.
func awaitIdle(t *testing.T) {
	t.Helper()
	gate := remotecache.SharedLoadGate(remotecache.DefaultMaxInflight)
	for range 500 {
		var held []func()
		for range remotecache.DefaultMaxInflight {
			release, err := gate.Acquire(context.Background())
			if err != nil {
				break
			}
			held = append(held, release)
		}
		for _, release := range held {
			release()
		}
		if len(held) == remotecache.DefaultMaxInflight {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("load slots were not returned")
}

// stalledTransport answers nothing until release is closed.
type stalledTransport struct {
	arrived atomic.Int32
	release chan struct{}
}

func (s *stalledTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.arrived.Add(1)
	select {
	case <-s.release:
		return nil, errors.New("released")
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
}

// saturate resolves twice as many distinct client_ids as the process may load
// and returns once every one has either failed or is stalled.
func saturate(t *testing.T, st *Store, base string, stalled func() int) {
	t.Helper()
	const callers = 2 * remotecache.DefaultMaxInflight
	var refused atomic.Int32
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); wg.Wait() })
	for i := range callers {
		wg.Go(func() {
			if _, err := st.GetClient(ctx, fmt.Sprintf("%s/c%d", base, i)); errors.Is(err, ErrUnavailable) {
				refused.Add(1)
			}
		})
	}
	for range 500 {
		if int(refused.Load())+stalled() >= callers {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("refused=%d stalled=%d, want %d in total", refused.Load(), stalled(), callers)
}

// requireRegisteredCapacity takes every slot the unregistered side must leave.
func requireRegisteredCapacity(t *testing.T) {
	t.Helper()
	gate := remotecache.SharedLoadGate(remotecache.DefaultMaxInflight)
	held := make([]func(), 0, remotecache.DefaultMaxInflight-MaxInflight)
	defer func() {
		for _, release := range held {
			release()
		}
	}()
	for i := range remotecache.DefaultMaxInflight - MaxInflight {
		release, err := gate.Acquire(context.Background())
		if err != nil {
			t.Fatalf("load %d for a registered client: %v, want %d free slots",
				i+1, err, remotecache.DefaultMaxInflight-MaxInflight)
		}
		held = append(held, release)
	}
}

// TestGetClient_StalledDocumentsLeaveCapacity holds as many documents open as
// the gate admits; a registered client's jwks_uri must still load.
//
//nolint:paralleltest // fills the process-wide load gate.
func TestGetClient_StalledDocumentsLeaveCapacity(t *testing.T) {
	t.Cleanup(func() { awaitIdle(t) })
	var arrived atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		arrived.Add(1)
		<-release
	}))
	t.Cleanup(srv.Close)
	h := newHarness(t, nil)
	t.Cleanup(func() { close(release) })

	saturate(t, h.store, srv.URL, func() int { return int(arrived.Load()) })
	requireRegisteredCapacity(t)
}

// TestGetClient_StalledSectorDocumentsLeaveCapacity stalls the fetch a
// document's validation makes while the document holds its own slot. The two
// draw on one budget and neither waits, so a full gate refuses instead of
// deadlocking.
//
//nolint:paralleltest // fills the process-wide load gate.
func TestGetClient_StalledSectorDocumentsLeaveCapacity(t *testing.T) {
	t.Cleanup(func() { awaitIdle(t) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(srv.Close)
	stall := &stalledTransport{release: make(chan struct{})}
	t.Cleanup(func() { close(stall.release) })
	resolver := sector.New(
		sector.AllowPrivateNetwork(),
		sector.WithLoadGate(remotecache.UnregisteredLoadGate()), sector.WithHTTPClient(&http.Client{Transport: stall}),
	)
	h := newHarness(t, func(cfg *Config) {
		cfg.Validate = func(_ []byte, url string) (*store.Client, error) {
			id := url[strings.LastIndex(url, "/")+1:]
			_, err := resolver.Resolve(context.Background(), "https://127.0.0.1/"+id, []string{"https://rp.example.com/cb"})
			return nil, err
		}
	})

	saturate(t, h.store, srv.URL, func() int { return int(stall.arrived.Load()) })
	if n := stall.arrived.Load(); n == 0 {
		t.Fatal("no sector fetch started: the nested case was not exercised")
	}
	requireRegisteredCapacity(t)
}
