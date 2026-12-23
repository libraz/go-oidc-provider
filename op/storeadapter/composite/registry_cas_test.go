package composite_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/composite"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// uncomparableStore is a backend whose dynamic type cannot be compared
// with ==.
type uncomparableStore struct {
	*inmem.Store
	_ []int
}

// TestClientRegistryCASFollowsTokenRouting pins that the combined client
// and token swap is offered only when one backend holds both records.
func TestClientRegistryCASFollowsTokenRouting(t *testing.T) {
	t.Parallel()
	shared, other := inmem.New(), inmem.New()
	uncomparable := uncomparableStore{Store: inmem.New()}
	for _, tc := range []struct {
		name string
		opts []composite.Option
		want bool
	}{
		{"one backend", []composite.Option{composite.WithDefault(shared)}, true},
		{"tokens routed apart", []composite.Option{
			composite.WithDefault(shared), composite.With(composite.RegistrationAccessTokens, other),
		}, false},
		{"uncomparable backend", []composite.Option{
			composite.WithDefault(shared),
			composite.With(composite.Clients, uncomparable), composite.With(composite.RegistrationAccessTokens, uncomparable),
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, err := composite.New(tc.opts...)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			registry, ok := s.ClientRegistry()
			if !ok {
				t.Fatal("ClientRegistry reported no registry")
			}
			if _, got := registry.(store.ClientRegistryCAS); got != tc.want {
				t.Fatalf("registry offers ClientRegistryCAS = %v, want %v", got, tc.want)
			}
		})
	}
}
