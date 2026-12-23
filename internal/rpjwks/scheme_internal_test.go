package rpjwks

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/netsec"
)

// TestFetch_RefusesPlainHTTPByDefault confirms keys are never fetched over
// plain http unless private networks are opted in.
func TestFetch_RefusesPlainHTTPByDefault(t *testing.T) {
	t.Parallel()

	rt := &flakyTransport{inner: http.DefaultTransport, err: errors.New("unreachable")}
	rt.failing.Store(10)
	f := New(Config{FetchError: errSentinel, BaseTransport: rt})
	_, err := f.ForConfigured().Fetch(context.Background(), "http://93.184.216.34/jwks")
	if !errors.Is(err, errSentinel) || !errors.Is(err, netsec.ErrSchemeNotAllowed) {
		t.Errorf("err=%v want the sentinel wrapping ErrSchemeNotAllowed", err)
	}
	if got := rt.hits.Load(); got != 0 {
		t.Errorf("round-trips=%d want 0", got)
	}

	srv := httptest.NewServer(jwksHandler("", "", &atomic.Int32{}))
	defer srv.Close()
	if _, err := New(Config{FetchError: errSentinel, AllowPrivateNetwork: true}).ForConfigured().Fetch(context.Background(), srv.URL); err != nil {
		t.Errorf("opted-in fetch over http: %v", err)
	}
}
