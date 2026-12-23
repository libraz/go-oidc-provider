package remotecache_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/remotecache"
)

// TestCache_LoaderDeadlineIsNegativeCached pins that an upstream which never
// answers is remembered like any other failure. The loader runs detached from
// its callers, so its deadline describes the upstream.
func TestCache_LoaderDeadlineIsNegativeCached(t *testing.T) {
	t.Parallel()

	cache := remotecache.New[string](remotecache.Config{NegativeTTL: time.Hour})
	var calls atomic.Int32
	loader := func(context.Context, string, bool) (string, error) {
		calls.Add(1)
		return "", fmt.Errorf("fetch: %w", context.DeadlineExceeded)
	}
	for range 3 {
		if _, err := cache.Load(context.Background(), "key", loader); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Load err=%v want context.DeadlineExceeded", err)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("loader ran %d times, want 1", got)
	}
}
