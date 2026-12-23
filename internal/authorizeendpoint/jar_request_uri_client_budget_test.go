//nolint:testpackage // drives fetchJARRequestURI against the real load gate.
package authorizeendpoint

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestFetchJARRequestURI_DocumentClientsLeaveSlotsForRegistered stalls one
// request_uri per client known only by its metadata document, as many as the
// whole process may load, one of them on a registered client's own URI.
//
//nolint:paralleltest // holds slots of the process-wide gate.
func TestFetchJARRequestURI_DocumentClientsLeaveSlotsForRegistered(t *testing.T) {
	var arrived atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/registered" || arrived.Load() == 0 {
			arrived.Add(1)
			<-release
			return
		}
		w.Header().Set("Content-Type", "application/oauth-authz-req+jwt")
		_, _ = w.Write([]byte("eyJhbGciOiJSUzI1NiJ9.PAYLOAD.SIGNATURE"))
	}))
	defer srv.Close()
	defer close(release)
	deps := jarFetchDeps(true)

	refused := make(chan int, remotecache.DefaultMaxInflight)
	load := func(uri string) {
		client := fakeClient(uri)
		client.Source = store.ClientSourceMetadataDocument
		rec := httptest.NewRecorder()
		fetchJARRequestURI(rec, jarFetchRequest(), deps, client, uri, "")
		refused <- rec.Code
	}
	stalled := func(want int32) {
		t.Helper()
		for end := time.Now().Add(4 * time.Second); arrived.Load() < want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("stalled loads=%d want %d", arrived.Load(), want)
			}
		}
	}
	registeredURI := srv.URL + "/registered"
	go load(registeredURI)
	stalled(1)
	for i := range remotecache.DefaultMaxInflight - 1 {
		go load(fmt.Sprintf("%s/%d", srv.URL, i))
	}
	stalled(remotecache.UnregisteredMaxInflight)
	for range remotecache.DefaultMaxInflight - remotecache.UnregisteredMaxInflight {
		select {
		case code := <-refused:
			if code != http.StatusServiceUnavailable {
				t.Errorf("document client over the budget: status=%d want 503", code)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("document clients hold more slots than their budget")
		}
	}

	rec := httptest.NewRecorder()
	if _, ok := fetchJARRequestURI(rec, jarFetchRequest(), deps, fakeClient(registeredURI), registeredURI, ""); !ok {
		t.Errorf("registered client refused: status=%d body=%q", rec.Code, rec.Body.String())
	}
}
