package remotecache_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/remotecache"
)

// steppedClock is read by the flights and moved by the test.
type steppedClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *steppedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *steppedClock) step(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// TestCache_PanickingLoaderIsAnError pins that a loader that panics fails its
// flight like one that returns an error: every waiter gets one, and the key
// loads again once the failure has expired.
func TestCache_PanickingLoaderIsAnError(t *testing.T) {
	t.Parallel()

	type load func(*remotecache.Cache[string], context.Context, string, remotecache.TTLLoader[string]) (string, error)
	for name, load := range map[string]load{
		"load":    (*remotecache.Cache[string]).LoadTTL,
		"refresh": (*remotecache.Cache[string]).RefreshTTL,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clock := &steppedClock{now: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
			cache := remotecache.New[string](remotecache.Config{Clock: clock, NegativeTTL: time.Second})
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			errs := make(chan error, 2)
			for range 2 {
				go func() {
					_, err := load(cache, context.Background(), "key", func(context.Context, string, bool) (string, time.Duration, error) {
						once.Do(func() { close(entered) })
						<-release
						panic("directory row 4711")
					})
					errs <- err
				}()
			}
			<-entered
			close(release)
			for range 2 {
				if err := <-errs; err == nil || strings.Contains(err.Error(), "4711") || !strings.Contains(err.Error(), "string") {
					t.Errorf("err = %v, want one with the type of the panic value and not its text", err)
				}
			}

			clock.step(time.Minute)
			got, err := load(cache, context.Background(), "key", func(context.Context, string, bool) (string, time.Duration, error) {
				return "value", 0, nil
			})
			if err != nil || got != "value" {
				t.Errorf("the next load = %q, %v; want the value", got, err)
			}
		})
	}
}
