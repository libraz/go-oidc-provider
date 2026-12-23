package proxy_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/proxy"
)

// TestParseCIDRs_NormalizesEachEntry pins the form both proxy lists compare
// peers against.
func TestParseCIDRs_NormalizesEachEntry(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"10.1.2.3/8":           "10.0.0.0/8",
		" 0.0.0.0/0":           "0.0.0.0/0",
		"\t::/0\n":             "::/0",
		"::ffff:10.0.0.0/104 ": "10.0.0.0/8",
	} {
		got, err := proxy.ParseCIDRs([]string{in})
		if err != nil {
			t.Errorf("ParseCIDRs(%q): %v", in, err)
			continue
		}
		if len(got) != 1 || got[0].String() != want {
			t.Errorf("ParseCIDRs(%q) = %v, want %s", in, got, want)
		}
	}
	for _, in := range []string{"", " ", "10.0.0.1", "::%eth0/0", "fe80::%eth0/10", "::ffff:0:0/90"} {
		if got, err := proxy.ParseCIDRs([]string{in}); err == nil {
			t.Errorf("ParseCIDRs(%q) = %v, want an error", in, got)
		}
	}
}
