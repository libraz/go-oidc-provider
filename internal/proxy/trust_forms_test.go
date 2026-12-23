package proxy_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/proxy"
)

// TestResolve_TrustMatchesEveryAddressForm pins that a configured prefix and
// a peer that name the same address match, whatever form either is written in.
func TestResolve_TrustMatchesEveryAddressForm(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, cidr, remote string
		trusted            bool
	}{
		{"mapped prefix, IPv4 peer", "::ffff:10.0.0.0/104", "10.1.2.3:80", true},
		{"mapped prefix, mapped peer", "::ffff:10.0.0.0/104", "[::ffff:10.1.2.3]:80", true},
		{"mapped prefix, other peer", "::ffff:10.0.0.0/104", "11.1.2.3:80", false},
		{"link-local peer with a zone", "fe80::/10", "[fe80::1%eth0]:80", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			trust, err := proxy.NewTrust([]string{tc.cidr})
			if err != nil {
				t.Fatalf("NewTrust: %v", err)
			}
			r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://op.example/", http.NoBody)
			r.RemoteAddr = tc.remote
			if got := proxy.Resolve(r, trust).Trusted; got != tc.trusted {
				t.Errorf("Trusted=%v want %v", got, tc.trusted)
			}
		})
	}
	if _, err := proxy.NewTrust([]string{"::ffff:0:0/90"}); err == nil {
		t.Error("NewTrust accepted a mapped prefix wider than the IPv4 space")
	}
}

// TestResolve_ForwardedHostExactEntries pins that an allowlist entry matches
// the value it spells, including a bare IPv6 literal and an explicit port.
func TestResolve_ForwardedHostExactEntries(t *testing.T) {
	t.Parallel()

	trust, err := proxy.NewTrustWithHosts([]string{"10.0.0.0/8"},
		[]string{"2001:db8::1", "op.example.com:8443"})
	if err != nil {
		t.Fatalf("NewTrustWithHosts: %v", err)
	}
	for host, want := range map[string]string{
		"2001:DB8::1":         "2001:DB8::1",
		"op.example.com:8443": "op.example.com:8443",
		"op.example.com":      "internal",
		"op.example.com:9443": "internal",
	} {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://internal/", http.NoBody)
		r.RemoteAddr = "10.0.0.1:80"
		r.Header.Set("X-Forwarded-Host", host)
		if got := proxy.Resolve(r, trust).Host; got != want {
			t.Errorf("X-Forwarded-Host %q: Host=%q want %q", host, got, want)
		}
	}
}
