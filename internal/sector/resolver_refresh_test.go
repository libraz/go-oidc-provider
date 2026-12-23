//nolint:testpackage // shares the resolver fixtures of this package.
package sector

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/remotecache"
)

// TestResolve_RereadsCachedDocumentThatLacksARedirect adds a redirect URI
// to the document after it was cached: the registration that names it is
// accepted, and one naming an unlisted URI fetches once per interval only.
func TestResolve_RereadsCachedDocumentThatLacksARedirect(t *testing.T) {
	t.Parallel()
	body, status, fetches := `["https://rp.example/a"]`, http.StatusOK, 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	clock := &fakeClock{now: time.Date(2026, 5, 3, 0, 0, 0, 0, time.UTC)}
	r := resolverWithServer(t, srv, WithClock(clock), WithNegativeCacheTTL(time.Minute))
	resolve := func(uri string) error {
		_, err := r.Resolve(context.Background(), srv.URL, []string{uri})
		return err
	}
	wantFetches := func(want int) {
		t.Helper()
		if fetches != want {
			t.Fatalf("fetches = %d, want %d", fetches, want)
		}
	}

	if err := resolve("https://rp.example/a"); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	body = `["https://rp.example/a","https://rp.example/b"]`
	if err := resolve("https://rp.example/b"); !errors.Is(err, ErrSectorRedirectMissing) {
		t.Fatalf("inside the interval: err = %v, want ErrSectorRedirectMissing", err)
	}
	wantFetches(1)
	clock.now = clock.now.Add(time.Minute)
	if err := resolve("https://rp.example/b"); err != nil {
		t.Fatalf("after the document gained the URI: %v", err)
	}
	wantFetches(2)

	clock.now = clock.now.Add(time.Minute)
	status = http.StatusBadGateway
	for range 3 {
		if err := resolve("https://rp.example/unlisted"); err == nil {
			t.Fatal("unlisted URI accepted")
		}
	}
	wantFetches(3)
	if err := resolve("https://rp.example/b"); err != nil {
		t.Fatalf("listed URI after a failed re-read: %v", err)
	}
	wantFetches(3)
}

// TestResolve_TakesAURLLoadSlot fills the process-wide gate: the resolver
// must refuse without fetching, and must not remember the refusal.
//
//nolint:paralleltest // holds every slot of the process-wide gate.
func TestResolve_TakesAURLLoadSlot(t *testing.T) {
	srv := newJSONServer(t, []byte(`["https://rp.example/cb"]`), "application/json")
	r := resolverWithServer(t, srv)
	gate := remotecache.SharedLoadGate(remotecache.DefaultMaxInflight)
	var releases []func()
	for {
		release, err := gate.Acquire(context.Background())
		if err != nil {
			break
		}
		releases = append(releases, release)
	}
	_, err := r.Resolve(context.Background(), srv.URL, []string{"https://rp.example/cb"})
	for _, release := range releases {
		release()
	}
	if !errors.Is(err, remotecache.ErrOverloaded) || !errors.Is(err, ErrSectorFetch) {
		t.Fatalf("err = %v, want ErrOverloaded under ErrSectorFetch", err)
	}
	if _, err := r.Resolve(context.Background(), srv.URL, []string{"https://rp.example/cb"}); err != nil {
		t.Fatalf("Resolve with free slots: %v", err)
	}
}
