// Package commitretry runs a transaction again when the database gave it up in
// favour of another one. Every transaction the OP opens goes through [Run].
package commitretry

import (
	"context"
	"errors"
	"time"

	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/op/store"
)

// MaxAttempts bounds the attempts of [Run]. A database also reports a conflict
// between different users who are served at once, so three attempts were too
// few for a busy OP.
const MaxAttempts = 8

// StartLimit is how long after the first attempt began a new one may still
// begin. Real collisions got through up to 1.8 s after their first try. A
// running attempt is never cut: its commit could take effect all the same.
const StartLimit = 3 * time.Second

// The wait before a retry doubles from firstWait to longestWait, so all the
// pauses of a request together stay below 0.6 seconds.
const (
	firstWait   = 5 * time.Millisecond
	longestWait = 160 * time.Millisecond
)

// Run runs attempt until it succeeds, fails with something other than
// [store.ErrConflict], has run [MaxAttempts] times, or has used up
// [StartLimit], as one that waited for a lock until the database gave up. The
// last error is returned as it is.
//
// Transactions that collided once collide again when they all start over at
// the same moment, so each retry waits for a random part of its turn first.
//
// Running attempt again must be indistinguishable from running it once: what
// it writes is staged in a transaction it owns, and the identifier of a record
// that may have been committed all the same is fixed before the first attempt.
//
// When ctx ends during a wait the result is the error of ctx, so a request
// its client gave up on is not read as a failure of the store.
func Run[T any](ctx context.Context, attempt func() (T, error)) (T, error) {
	starts, cancel := context.WithTimeout(ctx, StartLimit)
	defer cancel()
	for n := 1; ; n++ {
		value, err := attempt()
		if err == nil || !errors.Is(err, store.ErrConflict) || n >= MaxAttempts {
			return value, err
		}
		_ = Pause(starts, n) // the two checks below tell why it ended early
		if ctx.Err() != nil {
			return value, ctx.Err()
		}
		if starts.Err() != nil {
			return value, err
		}
	}
}

// Pause waits before the retry that follows the failed attempt n, and returns
// the error of ctx if that ends the wait. It is for a loop that cannot be
// [Run], as one that repeats a single statement.
func Pause(ctx context.Context, n int) error {
	select {
	case <-ctx.Done():
	case <-time.After(delay(n)):
	}
	return ctx.Err()
}

// delay returns the wait after the failed attempt n: a random time between
// half of the full wait and all of it.
func delay(n int) time.Duration {
	full := min(firstWait<<(n-1), longestWait)
	r, err := keys.RandomInt63Except(0)
	if err != nil {
		return full
	}
	return full/2 + time.Duration(r%int64(full/2+1))
}
