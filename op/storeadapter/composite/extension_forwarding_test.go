package composite_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/composite"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// coreOnlyStore is a backend whose approval substores implement the core
// interfaces and none of their extensions.
type coreOnlyStore struct{ *inmem.Store }

func (s *coreOnlyStore) DeviceCodes() store.DeviceCodeStore {
	return struct{ store.DeviceCodeStore }{s.Store.DeviceCodes()}
}

func (s *coreOnlyStore) CIBARequests() store.CIBARequestStore {
	return struct{ store.CIBARequestStore }{s.Store.CIBARequests()}
}

// TestSubstoreExtensionsFollowTheRoutedBackend pins that a composite
// offers an approval extension exactly when the backend it routes the
// substore to does, whatever the default backend offers.
func TestSubstoreExtensionsFollowTheRoutedBackend(t *testing.T) {
	t.Parallel()
	full, core := inmem.New(), &coreOnlyStore{Store: inmem.New()}
	for _, tc := range []struct {
		name            string
		fallback, route store.Store
		want            bool
	}{
		{"routed backend has them", core, full, true},
		{"routed backend lacks them", full, core, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, err := composite.New(composite.WithDefault(tc.fallback),
				composite.With(composite.DeviceCodes, tc.route), composite.With(composite.CIBARequests, tc.route))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if _, got := s.DeviceCodes().(store.DeviceCodeStoreAuthContext); got != tc.want {
				t.Errorf("DeviceCodes offers DeviceCodeStoreAuthContext = %v, want %v", got, tc.want)
			}
			if _, got := s.CIBARequests().(store.CIBARequestStoreAuthContext); got != tc.want {
				t.Errorf("CIBARequests offers CIBARequestStoreAuthContext = %v, want %v", got, tc.want)
			}
		})
	}
}
