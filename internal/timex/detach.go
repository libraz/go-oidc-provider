package timex

import (
	"context"
	"sync"
	"time"
)

// DetachTimeout is the usual limit of a section that runs under [Detach].
const DetachTimeout = 30 * time.Second

// Detached counts the sections of one Provider that run under [Detach], so
// that a shutdown can wait for them. The zero value is ready to use.
type Detached struct {
	mu      sync.Mutex
	running int
	idle    chan struct{} // closed when running falls to zero
}

type detachedKey struct{}

// Track returns a context whose [Detach] sections d counts.
func (d *Detached) Track(ctx context.Context) context.Context {
	return context.WithValue(ctx, detachedKey{}, d)
}

// Untracked returns a context whose [Detach] sections no shutdown waits for,
// whatever ctx carries. It is for work that belongs to no Provider, and says so
// at the call.
func Untracked(ctx context.Context) context.Context {
	return context.WithValue(ctx, detachedKey{}, (*Detached)(nil))
}

// Wait returns nil once no section runs, or the error of ctx when it ends
// first. A section that starts while Wait blocks is waited for too.
func (d *Detached) Wait(ctx context.Context) error {
	for {
		d.mu.Lock()
		running, idle := d.running, d.idle
		d.mu.Unlock()
		if running == 0 {
			return nil
		}
		select {
		case <-idle:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (d *Detached) enter() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.running == 0 {
		d.idle = make(chan struct{})
	}
	d.running++
}

func (d *Detached) leave() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.running--
	if d.running == 0 {
		close(d.idle)
	}
}

// Detach starts a section of work a request owes whether or not its caller
// stays connected: a rollback, the revocation of a replayed credential, or the
// read that finds the replay. The returned context ignores the cancellation of
// ctx, keeps its values and ends after limit. A nested section has a limit of
// its own.
//
// The returned function ends the section and MUST be called when the work is
// done, whether or not the limit has passed. Until then the [Detached] that
// tracks ctx counts it, because the server may not: an HTTP/2 server and
// [net/http.TimeoutHandler] both stop waiting for a handler whose client left.
// Two steps that belong together share one section, so the count does not fall
// to zero between them.
//
// A context MUST come from [Detached.Track] or [Untracked]. On any other the
// work still runs, since dropping it could drop a revocation, but no shutdown
// waits for it.
func Detach(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	detached, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	d, _ := ctx.Value(detachedKey{}).(*Detached)
	if d == nil {
		return detached, cancel
	}
	d.enter()
	leave := sync.OnceFunc(d.leave)
	return detached, func() {
		cancel()
		leave()
	}
}
