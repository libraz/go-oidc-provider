package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/proxy"
)

// TestResolve_EveryAddressTrusted pins what a prefix of length 0 does to
// the client address: a forwarded address of its family is skipped as
// another proxy, one of the other family is believed.
func TestResolve_EveryAddressTrusted(t *testing.T) {
	t.Parallel()

	const peerV4, peerV6 = "203.0.113.9", "2001:db8::9"
	const fwdV4, fwdV6 = "198.51.100.7", "2001:db8::77"
	both := []string{"0.0.0.0/0", "::/0"}
	for _, tc := range []struct {
		name            string
		cidrs           []string
		peer, fwd, want string
	}{
		{"v4 list, v4 peer, v4 forwarded", both[:1], peerV4, fwdV4, peerV4},
		{"v4 list, v4 peer, v6 forwarded", both[:1], peerV4, fwdV6, fwdV6},
		{"v4 list, v6 peer, v4 forwarded", both[:1], peerV6, fwdV4, peerV6},
		{"v6 list, v6 peer, v6 forwarded", both[1:], peerV6, fwdV6, peerV6},
		{"v6 list, v6 peer, v4 forwarded", both[1:], peerV6, fwdV4, fwdV4},
		{"v6 list, v4 peer, v6 forwarded", both[1:], peerV4, fwdV6, peerV4},
		{"both lists, v4 forwarded", both, peerV4, fwdV4, peerV4},
		{"both lists, v6 forwarded", both, peerV4, fwdV6, peerV4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			trust, err := proxy.NewTrust(tc.cidrs)
			if err != nil {
				t.Fatalf("NewTrust: %v", err)
			}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
			r.RemoteAddr = "[" + tc.peer + "]:4000"
			r.Header.Set("X-Forwarded-For", tc.fwd)
			if got := proxy.Resolve(r, trust).ClientIP.String(); got != tc.want {
				t.Errorf("client address = %s, want %s", got, tc.want)
			}
		})
	}
}
