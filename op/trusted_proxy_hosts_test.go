package op_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/proxy"
	"github.com/libraz/go-oidc-provider/op"
)

// forwardedHostHonoured reports whether a trusted proxy forwarding xfh is
// believed when the allowlist holds only entry.
func forwardedHostHonoured(t *testing.T, entry, xfh string) bool {
	t.Helper()
	trust, err := proxy.NewTrustWithHosts([]string{"10.0.0.0/8"}, []string{entry})
	if err != nil {
		t.Fatalf("NewTrustWithHosts(%q): %v", entry, err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://backend.internal/", http.NoBody)
	r.RemoteAddr = "10.0.0.1:1234"
	r.Header.Set("X-Forwarded-Host", xfh)
	return proxy.Resolve(r, trust).Host == xfh
}

// TestWithTrustedProxyHosts_RefusesEntriesThatNeverMatch ties what the
// option refuses to what the matcher does: every refused entry fails to
// match the header its author meant, and every accepted one matches.
func TestWithTrustedProxyHosts_RefusesEntriesThatNeverMatch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		entry, xfh string
		usable     bool
	}{
		{"alt.example.com", "alt.example.com", true},
		{"alt.example.com", "alt.example.com:8443", true},
		{"alt.example.com:8443", "alt.example.com:8443", true},
		{" Alt.Example.com ", "alt.example.com", true},
		{"[2001:db8::1]", "[2001:db8::1]:443", true},
		{"2001:db8::1", "2001:db8::1", true},
		{"https://alt.example.com", "alt.example.com", false},
		{"alt.example.com/", "alt.example.com", false},
		{"*.example.com", "alt.example.com", false},
		{"alt.example.com,b.example.com", "alt.example.com", false},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			t.Parallel()
			if got := forwardedHostHonoured(t, tc.entry, tc.xfh); got != tc.usable {
				t.Errorf("matcher honours %q for entry %q = %v, want %v", tc.xfh, tc.entry, got, tc.usable)
			}
			_, err := op.New(append(validBaseOpts(t),
				op.WithTrustedProxies("10.0.0.0/8"), op.WithTrustedProxyHosts(tc.entry))...)
			if tc.usable && err != nil {
				t.Errorf("op.New refused %q: %v", tc.entry, err)
			}
			if !tc.usable && (err == nil || !strings.Contains(err.Error(), tc.entry)) {
				t.Errorf("op.New with %q: err = %v, want an error naming the entry", tc.entry, err)
			}
		})
	}
}

// TestWithTrustedProxyHosts_NeedsTrustedProxies pins that the host list,
// which is read only for a trusted peer, is refused when no peer is.
func TestWithTrustedProxyHosts_NeedsTrustedProxies(t *testing.T) {
	t.Parallel()

	_, err := op.New(append(validBaseOpts(t), op.WithTrustedProxyHosts("alt.example.com"))...)
	if err == nil || !strings.Contains(err.Error(), "WithTrustedProxyHosts") || !strings.Contains(err.Error(), "WithTrustedProxies") {
		t.Fatalf("op.New: err = %v, want an error naming both options", err)
	}
}
