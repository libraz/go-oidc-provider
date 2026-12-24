package timex

import (
	"context"
	"time"
)

// DetachTimeout bounds the work that runs under [Detach].
const DetachTimeout = 30 * time.Second

// Detach returns a context for work a request owes whether or not its caller
// stays connected: a rollback, the revocation of a replayed credential, or
// the read that finds the replay. It ignores the cancellation of ctx, keeps
// its values and ends after [DetachTimeout]. The caller waits for the work
// and does not leave it to a goroutine, so a server that drains its requests
// before it closes the store closes it after the work.
func Detach(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), DetachTimeout)
}
