package timex_test

import (
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/timex"
)

func TestExpired(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		expiresAt time.Time
		now       time.Time
		want      bool
	}{
		{"just before", now.Add(time.Nanosecond), now, false},
		{"at the instant", now, now, true},
		{"after", now.Add(-time.Nanosecond), now, true},
		{"zero", time.Time{}, now, true},
		{"zero with a clock before it", time.Time{}, time.Time{}.Add(-time.Hour), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := timex.Expired(tc.expiresAt, tc.now); got != tc.want {
				t.Errorf("Expired(%v, %v) = %t, want %t", tc.expiresAt, tc.now, got, tc.want)
			}
		})
	}
}
