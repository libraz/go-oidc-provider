package composite_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/op/storeadapter/composite"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestNew_TreatsATypedNilStoreAsAbsent pins that a nil *inmem.Store passed
// to an option is the documented no-op, not a route that panics when used.
func TestNew_TreatsATypedNilStoreAsAbsent(t *testing.T) {
	t.Parallel()
	var none *inmem.Store
	base := inmem.New()
	s, err := composite.New(
		composite.WithDefault(base),
		composite.WithDefault(none),
		composite.With(composite.Sessions, none),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := s.Sessions().Find(t.Context(), "absent"); err == nil {
		t.Fatal("Find of an absent session: want an error, got nil")
	}
	if s.Sessions() != base.Sessions() {
		t.Fatal("sessions are not served by the default store")
	}
	if _, err := composite.New(composite.WithDefault(none)); err == nil {
		t.Fatal("New with only a nil store: want an error, got nil")
	}
}
