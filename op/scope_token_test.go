package op_test

import (
	"strconv"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestNew_RefusesScopeThatIsNoToken pins that an option naming a scope no
// request may carry (RFC 6749 §3.3) is a configuration error that names the
// option and the scope.
func TestNew_RefusesScopeThatIsNoToken(t *testing.T) {
	t.Parallel()

	options := map[string]func(name string) op.Option{
		"WithScope": func(name string) op.Option {
			return op.WithScope(op.Scope{Name: name, Public: true})
		},
		"WithStaticClients[0].Scopes[1]": func(name string) op.Option {
			return op.WithStaticClients(op.PublicClient{
				ID: "app", RedirectURIs: []string{"https://rp.example.com/cb"}, Scopes: []string{"openid", name},
			})
		},
		"WithProtectedResources[0].ScopesSupported[1]": func(name string) op.Option {
			return op.WithProtectedResources(op.ProtectedResource{
				Resource: "https://api.example.com", ScopesSupported: []string{"read", name},
			})
		},
	}
	for option, build := range options {
		for _, name := range []string{"read ", "\tread", "a b", `a"b`, `a\b`, "日本"} {
			t.Run(option+"/"+name, func(t *testing.T) {
				t.Parallel()
				_, err := op.New(append(validBaseOptsWithInmem(t), build(name))...)
				assertConfigurationError(t, err, option, strconv.Quote(name))
			})
		}
		t.Run(option+"/token", func(t *testing.T) {
			t.Parallel()
			if _, err := op.New(append(validBaseOptsWithInmem(t), build("https://api.example.com/read"))...); err != nil {
				t.Fatalf("op.New: %v", err)
			}
		})
	}
	_, err := op.SyncStaticClients(t.Context(), inmem.New(), op.PublicClient{
		ID: "app", RedirectURIs: []string{"https://rp.example.com/cb"}, Scopes: []string{"a b"},
	})
	assertConfigurationError(t, err, "WithStaticClients[0].Scopes[0]", `"a b"`)
	_, err = op.New(append(validBaseOptsWithInmem(t), op.WithScope(op.Scope{Name: "openid"}))...)
	assertConfigurationError(t, err, "WithScope: ", "openid")
}
