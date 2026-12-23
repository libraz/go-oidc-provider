package timex_test

import (
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/timex"
)

func TestTruncatesToZeroSeconds(t *testing.T) {
	t.Parallel()

	for d, want := range map[time.Duration]bool{
		-time.Millisecond:       false,
		0:                       false,
		time.Nanosecond:         true,
		time.Second - 1:         true,
		time.Second:             false,
		1500 * time.Millisecond: false,
	} {
		if got := timex.TruncatesToZeroSeconds(d); got != want {
			t.Errorf("TruncatesToZeroSeconds(%v) = %v, want %v", d, got, want)
		}
	}
}
