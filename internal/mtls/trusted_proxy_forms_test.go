package mtls_test

import (
	"net/netip"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/mtls"
)

// TestParseTrustedProxies_NormalizesEachEntry pins that an IPv4-mapped entry
// becomes the IPv4 range peers are compared against, and that surrounding
// space is dropped.
func TestParseTrustedProxies_NormalizesEachEntry(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"::ffff:10.0.0.0/104": "10.0.0.0/8",
		"::ffff:10.0.0.7":     "10.0.0.7/32",
		"2001:db8::/32":       "2001:db8::/32",
		"\t10.0.0.0/8":        "10.0.0.0/8",
		"10.0.0.7\t":          "10.0.0.7/32",
	} {
		got, err := mtls.ParseTrustedProxies([]string{in})
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got[0] != netip.MustParsePrefix(want) {
			t.Errorf("%s: got %v want %s", in, got[0], want)
		}
	}
	if _, err := mtls.ParseTrustedProxies([]string{"::ffff:0:0/90"}); err == nil {
		t.Error("accepted a mapped prefix wider than the IPv4 space")
	}
}
