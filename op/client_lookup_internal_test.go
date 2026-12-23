package op

import (
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// plainRegistryStore hides the compare-and-swap of the store it wraps.
type plainRegistryStore struct {
	store.Store
	registry store.ClientRegistry
}

func (s plainRegistryStore) ClientRegistry() (store.ClientRegistry, bool) { return s.registry, true }

// TestResolveClientRegistry_KeepsTheBackendsCapability pins that the exact
// lookup neither hides nor invents [store.ClientRegistryCAS].
func TestResolveClientRegistry_KeepsTheBackendsCapability(t *testing.T) {
	t.Parallel()
	backend := inmem.New()
	for name, tc := range map[string]struct {
		st                store.Store
		resolved, withCAS bool
	}{
		"with compare-and-swap":    {backend, true, true},
		"without compare-and-swap": {plainRegistryStore{backend, struct{ store.ClientRegistry }{backend}}, true, false},
		"typed nil":                {plainRegistryStore{backend, (*inmem.Store)(nil)}, false, false},
	} {
		registry, ok := resolveClientRegistry(tc.st)
		if ok != tc.resolved {
			t.Errorf("%s: resolved = %t, want %t", name, ok, tc.resolved)
		}
		if _, cas := registry.(store.ClientRegistryCAS); cas != tc.withCAS {
			t.Errorf("%s: compare-and-swap = %t, want %t", name, cas, tc.withCAS)
		}
	}
}
