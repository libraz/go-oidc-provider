package timex

import (
	"context"
	"sync"
	"time"
)

const (
	// DetachTimeout is the usual limit of a section that runs under [Detach].
	DetachTimeout = 30 * time.Second

	// SettleTimeout is the limit of work an anonymous caller can cause and
	// leave: a counter write, or the search for a replay. Each may hold a
	// connection of the database pool that long.
	SettleTimeout = 5 * time.Second
)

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

// sectionEnd is the key of the time the innermost [Detach] section ends at.
type sectionEnd struct{}

// Detach starts a section of work a request owes whether or not its caller
// stays connected: a rollback, or the revocation of a replayed credential. The
// returned context ignores the cancellation of ctx, keeps its values and ends
// after limit. A section inside another is more work of the same job and never
// outlasts it, so the limit of the outer one bounds the whole.
//
// The returned function ends the section and MUST be called when the work is
// done, whether or not the limit has passed. Until then the [Detached] that
// tracks ctx counts it, because the server may not: an HTTP/2 server and
// [net/http.TimeoutHandler] both stop waiting for a handler whose client left.
// Two steps that belong together share one section, so the count does not fall
// to zero between them.
//
// The context of a request MUST come from [Detached.Track]. On any other the
// work still runs, since dropping it could drop a revocation, but no shutdown
// waits for it.
func Detach(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	end := SystemClock.Now().Add(limit)
	if outer, ok := ctx.Value(sectionEnd{}).(time.Time); ok {
		end = nestedEnd(outer, end)
	}
	return section(ctx, end)
}

// nestedEnd is the end of a section inside one that ends at outer: outer, unless
// own comes first. Two that compare equal can still differ in wall time.
func nestedEnd(outer, own time.Time) time.Time {
	if own.Before(outer) {
		return own
	}
	return outer
}

// DetachRecord is [Detach] for writing down what happened, with
// [DetachTimeout] of its own wherever it runs: the record of a job that ran
// out of time is written after its limit. Only package audit may use it.
func DetachRecord(ctx context.Context) (context.Context, context.CancelFunc) {
	return section(ctx, SystemClock.Now().Add(DetachTimeout))
}

func section(ctx context.Context, end time.Time) (context.Context, context.CancelFunc) {
	leave := enterSection(ctx)
	detached, cancel := context.WithDeadline(context.WithValue(context.WithoutCancel(ctx), sectionEnd{}, end), end)
	return detached, func() {
		cancel()
		leave()
	}
}

// enterSection counts a section and returns the function that ends the count.
func enterSection(ctx context.Context) func() {
	d, ok := ctx.Value(detachedKey{}).(*Detached)
	if !ok {
		return func() {}
	}
	d.enter()
	return sync.OnceFunc(d.leave)
}

// Linger starts a section like [Detach] whose limit starts when ctx ends. The
// work has the time it always had while the caller stays, and limit once the
// caller has left. Its context then ends with [context.DeadlineExceeded].
func Linger(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	leave := enterSection(ctx)
	l := &lingering{Context: context.WithoutCancel(ctx), done: make(chan struct{})}
	stop := context.AfterFunc(ctx, func() { l.endAfter(limit) })
	return l, func() {
		stop()
		l.end(context.Canceled)
		leave()
	}
}

// lingering is the context of [Linger].
type lingering struct {
	context.Context // the values of the caller; never ends

	done  chan struct{}
	mu    sync.Mutex
	err   error
	timer *time.Timer
}

// Done implements [context.Context].
func (l *lingering) Done() <-chan struct{} { return l.done }

// Err implements [context.Context].
func (l *lingering) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

func (l *lingering) endAfter(limit time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err == nil {
		l.timer = time.AfterFunc(limit, func() { l.end(context.DeadlineExceeded) })
	}
}

func (l *lingering) end(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return
	}
	l.err = err
	close(l.done)
	if l.timer != nil {
		l.timer.Stop()
	}
}
