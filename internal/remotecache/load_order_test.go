//nolint:testpackage // shares the package's movable clock.
package remotecache

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestLoad_LateOutcomeKeepsNewerValue pins that a load finishing after another
// budget stored a newer value replaces it neither with a failure nor with what
// it read earlier, while a value that has expired is replaced.
func TestLoad_LateOutcomeKeepsNewerValue(t *testing.T) {
	t.Parallel()

	const key = "https://rp.example/jwks"
	errUpstream := errors.New("upstream failed")
	fixed := func(value string, err error) TTLLoader[string] {
		return func(context.Context, string, bool) (string, time.Duration, error) { return value, 0, err }
	}
	for name, tc := range map[string]struct {
		late    TTLLoader[string]
		refresh bool
		expired bool
		want    string
		wantErr error
	}{
		"late failure":                    {late: fixed("", errUpstream), want: "new"},
		"late older value":                {late: fixed("old", nil), want: "new"},
		"late failure of a refresh":       {late: fixed("", errUpstream), refresh: true, want: "new"},
		"late older value of a refresh":   {late: fixed("old", nil), refresh: true, want: "new"},
		"late failure, newer one expired": {late: fixed("", errUpstream), expired: true, wantErr: errUpstream},
		"late value, newer one expired":   {late: fixed("old", nil), expired: true, want: "old"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			clock := &movableClock{now: time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)}
			c := New[string](Config{Clock: clock, TTL: time.Minute})
			started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			go func() {
				defer close(done)
				load := c.LoadTTL
				if tc.refresh {
					load = c.RefreshTTL
				}
				_, _ = load(ctx, key, func(ctx context.Context, stale string, ok bool) (string, time.Duration, error) {
					close(started)
					<-release
					return tc.late(ctx, stale, ok)
				})
			}()
			<-started
			c.Put(key, "new")
			if tc.expired {
				clock.now = clock.now.Add(2 * time.Minute)
			}
			close(release)
			<-done
			if v, ok, err := c.Get(key); !ok || v != tc.want || !errors.Is(err, tc.wantErr) {
				t.Errorf("Get = (%q, %t, %v), want (%q, %v)", v, ok, err, tc.want, tc.wantErr)
			}
		})
	}
}
