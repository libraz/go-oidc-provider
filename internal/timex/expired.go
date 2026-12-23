package timex

import "time"

// Expired reports whether an artifact the OP gave a lifetime is over at now.
// It is over from expiresAt on. A zero expiresAt counts as over: the OP always
// writes one, so a record without it is not one the OP can vouch for. A store
// deciding what to keep reads zero the other way, as "no expiry".
func Expired(expiresAt, now time.Time) bool {
	return expiresAt.IsZero() || !now.Before(expiresAt)
}
