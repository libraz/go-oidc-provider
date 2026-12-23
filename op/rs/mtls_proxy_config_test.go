package rs_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/rs"
)

// TestNew_HoldsTheMTLSProxyToTheRulesOfTheOP pins that a certificate proxy
// op.New refuses is refused here too: with every address trusted, a stolen
// bound token would work with the public certificate alone.
func TestNew_HoldsTheMTLSProxyToTheRulesOfTheOP(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	for name, tc := range map[string]struct {
		header string
		list   []string
		want   string // empty: accepted
	}{
		"every IPv4 address":     {"X-Client-Cert", []string{"10.0.0.0/8", "0.0.0.0/0"}, "0.0.0.0/0"},
		"every IPv6 address":     {"X-Client-Cert", []string{"::/0"}, "::/0"},
		"an address over /0":     {"X-Client-Cert", []string{"203.0.113.7/0"}, "0.0.0.0/0"},
		"IPv4-mapped":            {"X-Client-Cert", []string{"::ffff:0.0.0.0/96"}, "0.0.0.0/0"},
		"surrounding space":      {"X-Client-Cert", []string{" 0.0.0.0/0"}, "0.0.0.0/0"},
		"zoned address":          {"X-Client-Cert", []string{"fe80::1%eth0"}, "zone"},
		"list without a header":  {"", []string{"10.0.0.0/8"}, "HeaderName"},
		"header with a space":    {"X-Client-Cert ", []string{"10.0.0.0/8"}, "HeaderName"},
		"header with a colon":    {"X-Client-Cert:", []string{"10.0.0.0/8"}, "HeaderName"},
		"private ranges":         {"X-Client-Cert", []string{"10.0.0.0/8", "fd00::/8"}, ""},
		"read back from no list": {"", nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := f.config()
			cfg.MTLSProxy = &op.MTLSProxy{HeaderName: tc.header, TrustedProxies: tc.list}
			_, err := rs.New(cfg)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rs.New: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), "Config.MTLSProxy") || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("err = %v, want a refusal of Config.MTLSProxy naming %q", err, tc.want)
			}
		})
	}
}
