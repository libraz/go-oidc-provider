//nolint:testpackage // white-box: shares the package's harness.
package cimd

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestGetClient_ValidatorOverloadIsUnavailableAndNotCached: a validator that
// could not fetch for want of capacity has not judged the document.
func TestGetClient_ValidatorOverloadIsUnavailableAndNotCached(t *testing.T) {
	t.Parallel()
	srv := newDocServer(t, serveDocument(nil, nil))
	overloaded := true
	h := newHarness(t, func(cfg *Config) {
		cfg.Validate = func(raw []byte, url string) (*store.Client, error) {
			if overloaded {
				return nil, fmt.Errorf("sector: %w", remotecache.ErrOverloaded)
			}
			return testValidate(raw, url)
		}
	})
	ctx := context.Background()

	_, err := h.store.GetClient(ctx, srv.id())
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("err=%v, want ErrUnavailable and not ErrNotFound", err)
	}
	if n := h.rec.count(); n != 0 {
		t.Fatalf("audit events=%d for an overload refusal, want 0", n)
	}
	overloaded = false
	if _, err := h.store.GetClient(ctx, srv.id()); err != nil {
		t.Fatalf("GetClient after capacity returned: %v", err)
	}
}
