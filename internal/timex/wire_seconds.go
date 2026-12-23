package timex

import "time"

// TruncatesToZeroSeconds reports whether d is a positive duration that a
// field carrying whole seconds, such as expires_in or interval, would
// render as 0.
func TruncatesToZeroSeconds(d time.Duration) bool {
	return d > 0 && d < time.Second
}
