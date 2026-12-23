package op_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/profile"
)

// everyAddress maps each spelling of a prefix of length 0 to its
// normalized form.
var everyAddress = map[string]string{
	"0.0.0.0/0":         "0.0.0.0/0",
	"::/0":              "::/0",
	"203.0.113.7/0":     "0.0.0.0/0",
	"::ffff:0.0.0.0/96": "0.0.0.0/0",
	"2001:db8::1/0":     "::/0",
	"\t0.0.0.0/0":       "0.0.0.0/0",
	"::/0\n":            "::/0",
}

// TestNew_RefusesAnMTLSProxyListHoldingEveryAddress pins the refusal for
// the list in force, whether it is the option's own or the fallback, and
// whatever the profile.
func TestNew_RefusesAnMTLSProxyListHoldingEveryAddress(t *testing.T) {
	t.Parallel()

	proxied := func(own ...string) op.Option {
		return op.WithMTLSProxy(op.MTLSProxy{HeaderName: "X-Client-Cert", TrustedProxies: own})
	}
	for profileName, base := range map[string][]op.Option{
		"no profile":     {op.WithFeature(feature.MTLS)},
		"OIDC Core":      {op.WithFeature(feature.MTLS), op.WithProfile(profile.OIDCCore)},
		"FAPI2 Baseline": {op.WithFeature(feature.MTLS), op.WithProfile(profile.FAPI2Baseline)},
	} {
		check := func(name, want string, opts ...op.Option) {
			t.Run(profileName+" "+name, func(t *testing.T) {
				t.Parallel()
				_, err := op.New(append(append(validBaseOpts(t), base...), opts...)...)
				if want == "" {
					if err != nil {
						t.Fatalf("op.New: %v", err)
					}
					return
				}
				if err == nil {
					t.Fatal("op.New accepted the list")
				}
				for _, part := range []string{"WithMTLSProxy", want, "list the addresses of the proxy"} {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("err = %v, want it to contain %q", err, part)
					}
				}
			})
		}
		for prefix, normalized := range everyAddress {
			check("own list "+prefix, normalized, proxied(prefix))
			check("own list, second entry "+prefix, normalized, proxied("10.0.0.0/8", prefix))
			check("fallback "+prefix, normalized, proxied(), op.WithTrustedProxies("10.0.0.0/8", prefix))
			// The narrower list is the one in force.
			check("only in the other list "+prefix, "", proxied("10.0.0.0/8"), op.WithTrustedProxies(prefix))
		}
		check("private range", "", proxied("10.0.0.0/8", "fd00::/8"))
		check("halves", "", proxied("0.0.0.0/1", "128.0.0.0/1"))
	}
}

// TestNew_RefusesAZonedProxyEntry pins that neither list accepts an IPv6
// zone, which peers are compared without.
func TestNew_RefusesAZonedProxyEntry(t *testing.T) {
	t.Parallel()

	for _, entry := range []string{"::%eth0/0", "fe80::%eth0/10", "fe80::1%eth0"} {
		for name, opt := range map[string]op.Option{
			"WithMTLSProxy":      op.WithMTLSProxy(op.MTLSProxy{HeaderName: "X-Client-Cert", TrustedProxies: []string{entry}}),
			"WithTrustedProxies": op.WithTrustedProxies(entry),
		} {
			_, err := op.New(append(validBaseOpts(t), op.WithFeature(feature.MTLS), opt)...)
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s(%q): err = %v, want a refusal naming the option", name, entry, err)
			}
		}
	}
}

// TestNew_WarnsAboutATrustedProxyListHoldingEveryAddress pins one startup
// warning per Provider for such a list, and none for an ordinary one.
func TestNew_WarnsAboutATrustedProxyListHoldingEveryAddress(t *testing.T) {
	t.Parallel()

	check := func(name, want string, cidrs ...string) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := validBaseOpts(t)
			if len(cidrs) > 0 {
				opts = append(opts, op.WithTrustedProxies(cidrs...))
			}
			logged, err := newWithInfoLog(t, opts...)
			if err != nil {
				t.Fatalf("op.New: %v", err)
			}
			var got []string
			for line := range strings.Lines(logged) {
				if strings.Contains(line, "WithTrustedProxies contains") {
					got = append(got, line)
				}
			}
			if want == "" {
				if len(got) != 0 {
					t.Errorf("unexpected warning: %v", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], "WARN") || !strings.Contains(got[0], "contains "+want+",") {
				t.Errorf("records = %v, want one warning naming %s", got, want)
			}
		})
	}
	for prefix, normalized := range everyAddress {
		check(prefix, normalized, "10.0.0.0/8", prefix)
	}
	check("both families", "0.0.0.0/0", "0.0.0.0/0", "::/0")
	check("private ranges", "", "10.0.0.0/8", "fd00::/8")
	check("no list", "")
}
