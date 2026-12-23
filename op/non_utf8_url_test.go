package op_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// JSON replaces a byte that is not UTF-8, so a published URL or a token claim
// would differ from the configured value.
func TestNew_RefusesURLThatIsNotUTF8(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		opt    op.Option
		option string
	}{
		"issuer path":     {op.WithIssuer("https://idp.example.com/a\xffb"), "WithIssuer"},
		"issuer host":     {op.WithIssuer("https://idp\xff.example.com"), "WithIssuer"},
		"surrogate half":  {op.WithIssuer("https://idp.example.com/\xed\xa0\x80"), "WithIssuer"},
		"resource query":  {op.WithProtectedResources(op.ProtectedResource{Resource: "https://api.example.com/?a=\xff"}), "WithProtectedResources"},
		"resource host":   {op.WithProtectedResources(op.ProtectedResource{Resource: "https://api\xff.example.com"}), "WithProtectedResources"},
		"audience format": {op.WithAccessTokenFormatPerAudience(map[string]op.AccessTokenFormat{"https://api.example.com/?a=\xff": op.AccessTokenFormatOpaque}), "WithAccessTokenFormatPerAudience"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := op.New(append(validBaseOptsWithInmem(t), tc.opt)...)
			assertConfigurationError(t, err, tc.option)
		})
	}
	for name, opt := range map[string]op.Option{
		"escaped issuer byte":   op.WithIssuer("https://idp.example.com/a%FFb"),
		"issuer in UTF-8":       op.WithIssuer("https://idp.example.com/日本"),
		"resource path escaped": op.WithProtectedResources(op.ProtectedResource{Resource: "https://api.example.com/a%FFb"}),
	} {
		if _, err := op.New(append(validBaseOptsWithInmem(t), opt)...); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
