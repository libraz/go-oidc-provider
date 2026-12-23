package op

import (
	"time"

	"github.com/libraz/go-oidc-provider/internal/timex"
)

// checkWireSeconds rejects a negative duration and a positive one below a
// second for the setting called name. Zero keeps its meaning of "use the
// default".
//
// It guards every configured lifetime or interval the OP reports in whole
// seconds: expires_in, interval, and the exp of a token or introspection
// response, where a shorter value would read as zero or as already expired.
// Durations that never reach the wire in seconds are exempt: the refresh
// grace period, the initial access token lifetime, [StepEmailOTP.CodeTTL],
// [PrimaryPasskey.SessionTTL] and the back-channel logout timeouts.
func checkWireSeconds(name string, d time.Duration) error {
	switch {
	case d < 0:
		return newConfigurationError(name+" requires a non-negative duration", nil)
	case timex.TruncatesToZeroSeconds(d):
		return newConfigurationError(name+" must be at least one second, got "+d.String()+"; clients see it in whole seconds", nil)
	}
	return nil
}
