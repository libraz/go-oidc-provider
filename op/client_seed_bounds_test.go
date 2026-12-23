package op_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
)

// TestWithStaticClients_StorageBounds drives metadata that a shipped store
// cannot hold through op.New, with the largest accepted value beside it.
func TestWithStaticClients_StorageBounds(t *testing.T) {
	t.Parallel()

	const callback, maxText = "https://rp.example.com/cb", 65535
	uri := func(size int) string {
		const base = "https://rp.example.com/logout?"
		return base + strings.Repeat("a", size-len(base))
	}
	// jwks pads a usable set with a member no reader looks at.
	jwks := func(size int) []byte {
		usable := string(validStaticJWKS(t))
		head := usable[:len(usable)-1] + `,"x-pad":"`
		return []byte(head + strings.Repeat("a", size-len(head)-2) + `"}`)
	}
	// redirects is a list no member limit applies to, only the total does.
	redirects := func(n int) []string {
		out := append(make([]string, 0, n+1), callback)
		for i := range n {
			out = append(out, fmt.Sprintf("%s/%d?%s", callback, i, strings.Repeat("a", 60000)))
		}
		return out
	}
	public := func(redirectURIs []string, logout string) op.ClientSeed {
		return op.PublicClient{ID: "rp", RedirectURIs: redirectURIs, BackchannelLogoutURI: logout, Scopes: []string{"openid"}}
	}
	keyed := func(jwks []byte) op.ClientSeed {
		return op.PrivateKeyJWTClient{ID: "rp", JWKS: jwks, RedirectURIs: redirects(0), Scopes: []string{"openid"}}
	}
	certificate := func(dn string) op.ClientSeed {
		return op.TLSClientAuthClient{ID: "rp", SubjectDN: dn, RedirectURIs: redirects(0), Scopes: []string{"openid"}}
	}

	for name, tc := range map[string]struct {
		seed op.ClientSeed
		want string
	}{
		"longest URI":            {public(redirects(0), uri(maxText)), ""},
		"URI too long":           {public(redirects(0), uri(maxText+1)), "backchannel_logout_uri"},
		"largest jwks":           {keyed(jwks(maxText)), ""},
		"jwks too large":         {keyed(jwks(maxText + 1)), "jwks"},
		"longest subject DN":     {certificate("CN=" + strings.Repeat("a", maxText-3)), ""},
		"subject DN too long":    {certificate("CN=" + strings.Repeat("a", maxText-2)), "tls_client_auth_subject_dn"},
		"subject DN with NUL":    {certificate("CN=a\x00b"), "tls_client_auth_subject_dn"},
		"subject DN, not UTF-8":  {certificate("CN=a\xff"), "tls_client_auth_subject_dn"},
		"total within the limit": {public(redirects(5), ""), ""},
		"total too large":        {public(redirects(6), ""), "in total"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := op.New(append(validBaseOptsWithInmem(t), op.WithFeature(feature.MTLS), op.WithStaticClients(tc.seed))...)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("op.New: %.300v", err)
			case tc.want != "" && (!op.IsServerError(err) || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("op.New = %.300v, want a configuration error naming %s", err, tc.want)
			}
		})
	}
}
