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

// The wait before a retry doubles from firstWait to longestWait, which keeps a
// request that spends every attempt below 0.6 seconds of waiting.
const (
	firstWait   = 5 * time.Millisecond
	longestWait = 160 * time.Millisecond
)

// Run runs attempt until it succeeds, fails with something other than
// [store.ErrConflict], or has run [MaxAttempts] times. The last error is
// returned as it is. Transactions that collided once collide again when they
// all start over at the same moment, so each retry waits for a random part of
// its turn first.
//
// Running attempt again must be indistinguishable from running it once: what
// it writes is staged in a transaction it owns, and the identifier of a record
// that may have been committed all the same is fixed before the first attempt.
//
// When ctx ends during a wait the result is the error of ctx, so a request
// its client gave up on is not read as a failure of the store.
func Run[T any](ctx context.Context, attempt func() (T, error)) (T, error) {
	for n := 1; ; n++ {
		value, err := attempt()
		if err == nil || !errors.Is(err, store.ErrConflict) || n >= MaxAttempts {
			return value, err
		}
		select {
		case <-ctx.Done():
			return value, ctx.Err()
		case <-time.After(delay(n)):
		}
	}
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
