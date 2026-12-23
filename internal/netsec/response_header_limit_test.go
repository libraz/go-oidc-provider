package netsec_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/netsec"
)

// TestNewHTTPClient_BoundsResponseHeaders confirms a peer cannot make the OP
// buffer an arbitrary header section, over HTTP/1.1 or HTTP/2, and that a
// caller transport's own smaller limit survives.
func TestNewHTTPClient_BoundsResponseHeaders(t *testing.T) {
	t.Parallel()

	plain := func(*httptest.Server) http.RoundTripper { return nil }
	caller := func(limit int64) func(*httptest.Server) http.RoundTripper {
		return func(srv *httptest.Server) http.RoundTripper {
			tr, ok := srv.Client().Transport.(*http.Transport)
			if !ok {
				t.Fatalf("server client transport is %T", srv.Client().Transport)
			}
			tr = tr.Clone()
			tr.MaxResponseHeaderBytes = limit
			return tr
		}
	}
	for name, tc := range map[string]struct {
		h2     bool
		base   func(*httptest.Server) http.RoundTripper
		size   int
		refuse bool
	}{
		"default transport over the limit":   {base: plain, size: 128 << 10, refuse: true},
		"default transport under the limit":  {base: plain, size: 32 << 10},
		"caller transport without a limit":   {base: caller(0), size: 128 << 10, refuse: true},
		"caller transport with a larger one": {base: caller(1 << 20), size: 128 << 10, refuse: true},
		"caller transport with a smaller":    {base: caller(8 << 10), size: 32 << 10, refuse: true},
		"caller transport under the limit":   {base: caller(0), size: 32 << 10},
		"http2 over the limit":               {h2: true, base: caller(0), size: 128 << 10, refuse: true},
		"http2 under the limit":              {h2: true, base: caller(0), size: 32 << 10},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for range tc.size >> 10 {
					w.Header().Add("X-Pad", strings.Repeat("a", 1<<10))
				}
			}))
			if tc.h2 {
				srv.EnableHTTP2 = true
				srv.StartTLS()
			} else {
				srv.Start()
			}
			defer srv.Close()

			client := netsec.NewHTTPClient(netsec.Options{AllowPrivate: true, BaseTransport: tc.base(srv)})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp, err := client.Do(req)
			if err != nil {
				if !tc.refuse {
					t.Fatalf("Get: %v", err)
				}
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if tc.refuse {
				t.Fatalf("accepted a %d-byte header section", tc.size)
			}
			if tc.h2 && resp.ProtoMajor != 2 {
				t.Fatalf("proto=%s want HTTP/2", resp.Proto)
			}
		})
	}
}
