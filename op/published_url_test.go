package op_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
)

// TestNew_HoldsEveryPublishedURLToOneRule covers each option that publishes a
// URL the OP does not serve itself.
func TestNew_HoldsEveryPublishedURLToOneRule(t *testing.T) {
	t.Parallel()

	resource := op.ProtectedResource{Resource: "https://api.example.com"}
	members := map[string]struct {
		set                                 func(string) op.Option
		remoteHTTP, loopbackHTTP, fragments bool
	}{
		"service_documentation": {set: func(u string) op.Option {
			return op.WithDiscoveryMetadata(op.DiscoveryMetadata{ServiceDocumentation: u})
		}, loopbackHTTP: true},
		"op_policy_uri": {set: func(u string) op.Option {
			return op.WithDiscoveryMetadata(op.DiscoveryMetadata{OPPolicyURI: u})
		}, loopbackHTTP: true},
		"op_tos_uri": {set: func(u string) op.Option {
			return op.WithDiscoveryMetadata(op.DiscoveryMetadata{OPTermsOfServiceURI: u})
		}, loopbackHTTP: true},
		"mtls_endpoint_aliases[token_endpoint]": {set: func(u string) op.Option {
			return op.WithDiscoveryMetadata(op.DiscoveryMetadata{MTLSEndpointAliases: map[string]string{"token_endpoint": u}})
		}, loopbackHTTP: true},
		"WithProtectedResources[0].JWKSURI": {set: func(u string) op.Option {
			r := resource
			r.JWKSURI = u
			return op.WithProtectedResources(r)
		}},
		"WithProtectedResources[0].ResourceDocumentation": {set: func(u string) op.Option {
			r := resource
			r.ResourceDocumentation = u
			return op.WithProtectedResources(r)
		}, remoteHTTP: true, loopbackHTTP: true, fragments: true},
		"DeviceCodeGrant.VerificationURI": {set: func(u string) op.Option {
			return op.WithDeviceCodeGrant(op.DeviceCodeGrant{VerificationURI: u})
		}, remoteHTTP: true, loopbackHTTP: true, fragments: true},
	}
	for name, m := range members {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for raw, want := range map[string]string{
				"https://www.example.com/a%20b?x=1":  "",
				"https://xn--wgv71a.example/":        "",
				"http://localhost:8080/a":            unless(m.loopbackHTTP, "absolute"),
				"http://www.example.com/a":           unless(m.remoteHTTP, "absolute"),
				"https://www.example.com/a#part":     unless(m.fragments, "fragment"),
				" https://www.example.com/":          "absolute",
				"https://www.example.com/ ":          "RFC 3986",
				"https://www.example.com/\n":         "absolute",
				" ":                                  "absolute",
				"/a":                                 "absolute",
				"www.example.com/a":                  "absolute",
				"https:///a":                         "absolute",
				"https://www.example.com/%zz":        "absolute",
				"javascript://www.example.com/%0a1":  "absolute",
				"https://user@www.example.com/":      "userinfo",
				"https://www.example.com:65536/":     "port",
				"https://日本.example/":                "xn-- form",
				"https://127.1/":                     "ends in a number",
				"https://www.example.com/日本":         "RFC 3986",
				"https://www.example.com/a b":        "RFC 3986",
				"https://www.example.com/\"><script": "RFC 3986",
			} {
				_, err := op.New(append(validBaseOptsWithInmem(t), op.WithFeature(feature.MTLS), m.set(raw))...)
				if want == "" {
					if err != nil {
						t.Errorf("%q: op.New: %v", raw, err)
					}
					continue
				}
				var opErr *op.Error
				if !errors.As(err, &opErr) || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), want) {
					t.Errorf("%q: err = %v, want a configuration error naming %s and %q", raw, err, name, want)
				}
			}
		})
	}
}

func unless(admitted bool, problem string) string {
	if admitted {
		return ""
	}
	return problem
}
