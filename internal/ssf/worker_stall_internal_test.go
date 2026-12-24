package ssf

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// stall blocks its first call until the context of the call ends, as a store
// that no longer answers does.
type stall struct {
	entered chan struct{}
	called  atomic.Bool
}

func newStall() *stall { return &stall{entered: make(chan struct{})} }

func (s *stall) wait(ctx context.Context) error {
	if s == nil || s.called.Swap(true) {
		return nil
	}
	close(s.entered)
	<-ctx.Done()
	return ctx.Err()
}

type stallingQueue struct {
	store.SSFEventStore
	ack, reschedule, claim, sweep *stall
}

func (q *stallingQueue) Ack(ctx context.Context, streamID string, jtis []string) error {
	if err := q.ack.wait(ctx); err != nil {
		return err
	}
	return q.SSFEventStore.Ack(ctx, streamID, jtis)
}

func (q *stallingQueue) Reschedule(ctx context.Context, jti string, next time.Time, attempts int) error {
	if err := q.reschedule.wait(ctx); err != nil {
		return err
	}
	return q.SSFEventStore.Reschedule(ctx, jti, next, attempts)
}

func (q *stallingQueue) ClaimDue(ctx context.Context, now time.Time, n, perStream int, lease time.Duration) ([]*store.SSFEvent, error) {
	if err := q.claim.wait(ctx); err != nil {
		return nil, err
	}
	return q.SSFEventStore.ClaimDue(ctx, now, n, perStream, lease)
}

func (q *stallingQueue) DeleteExpired(ctx context.Context, now time.Time) (int, error) {
	if err := q.sweep.wait(ctx); err != nil {
		return 0, err
	}
	return q.SSFEventStore.DeleteExpired(ctx, now)
}

type stallingStreams struct {
	store.SSFStreamStore
	get *stall
}

func (s *stallingStreams) Get(ctx context.Context, id string) (*store.SSFStream, error) {
	if err := s.get.wait(ctx); err != nil {
		return nil, err
	}
	return s.SSFStreamStore.Get(ctx, id)
}

// lockedLog is a log target several goroutines may write.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) count(text string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.buf.String(), text)
}

// stallingWorker returns a worker of e over a queue and streams the caller may
// stall, with a short limit on each store call.
func (e *workerEnv) stallingWorker(t *testing.T) (*Worker, *stallingQueue, *stallingStreams, *lockedLog) {
	t.Helper()
	queue := &stallingQueue{SSFEventStore: e.st.SSFEvents()}
	streams := &stallingStreams{SSFStreamStore: e.st.SSFStreams()}
	log := &lockedLog{}
	w, err := NewWorker(WorkerDeps{
		Events: queue, Streams: streams, Sealer: e.sealer, SigningKey: e.w.signingKey,
		AllowInsecureForDev: true, Audit: e.rec, Clock: fixedClock(testNow),
		Logger: slog.New(slog.NewTextHandler(log, nil)),
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	w.interval = 5 * time.Millisecond
	w.storeTimeout, w.sweepTimeout = 50*time.Millisecond, 50*time.Millisecond
	return w, queue, streams, log
}

// TestWorker_OutlivesAStalledStore stalls one store call of the loop. The call
// ends at its limit, one line says so, and a later round delivers a new SET.
func TestWorker_OutlivesAStalledStore(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		status int // answer of the receiver of the first SET
		stall  func(*stallingQueue, *stallingStreams, *stall)
		line   string
	}{
		"ack":            {http.StatusAccepted, func(q *stallingQueue, _ *stallingStreams, s *stall) { q.ack = s }, "ssf: ack SET"},
		"reschedule":     {http.StatusServiceUnavailable, func(q *stallingQueue, _ *stallingStreams, s *stall) { q.reschedule = s }, "ssf: reschedule SET"},
		"claim":          {http.StatusAccepted, func(q *stallingQueue, _ *stallingStreams, s *stall) { q.claim = s }, "ssf: claim due SETs"},
		"stream read":    {http.StatusAccepted, func(_ *stallingQueue, r *stallingStreams, s *stall) { r.get = s }, "ssf: load stream for push"},
		"delete expired": {http.StatusAccepted, func(q *stallingQueue, _ *stallingStreams, s *stall) { q.sweep = s }, "ssf: delete expired SETs"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newWorkerEnv(t)
			w, queue, streams, log := e.stallingWorker(t)
			stalled := newStall()
			tc.stall(queue, streams, stalled)
			_, first := newWorkerReceiver(t, tc.status, "")
			s := e.pushStream(t, "rp-1", first.URL, "")
			e.enqueue(t, s.ID, s.ClientID, "jti-1", 0, testNow)

			w.Start(t.Context())
			t.Cleanup(w.Stop)
			select {
			case <-stalled.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("the stalled call was never made")
			}
			url, taken := acceptingReceiver(t)
			next := e.pushStream(t, "rp-2", url, "")
			e.enqueue(t, next.ID, next.ClientID, "jti-2", 0, testNow)
			for deadline := time.After(10 * time.Second); taken.Load() == 0; {
				select {
				case <-deadline:
					t.Fatal("no round ran after the stalled one")
				case <-time.After(5 * time.Millisecond):
				}
			}
			if got := log.count(`msg="` + tc.line + `"`); got != 1 {
				t.Errorf("%q logged %d times, want once", tc.line, got)
			}
		})
	}
}

// TestWorker_StopWaitsForASettle stops the worker while the store holds the ack
// of a delivered SET. The write goes on, a shutdown waits for it, and both end
// at its limit.
func TestWorker_StopWaitsForASettle(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	w, queue, _, _ := e.stallingWorker(t)
	w.storeTimeout = 500 * time.Millisecond
	queue.ack = newStall()
	url, _ := acceptingReceiver(t)
	s := e.pushStream(t, "rp-1", url, "")
	e.enqueue(t, s.ID, s.ClientID, "jti-1", 0, testNow)

	var tracker timex.Detached
	w.Start(tracker.Track(t.Context()))
	select {
	case <-queue.ack.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the SET was never acked")
	}
	w.Stop()
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := tracker.Wait(ended); err == nil {
		t.Error("the write is not counted, so a shutdown would not wait for it")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := tracker.Wait(ctx); err != nil {
		t.Errorf("Wait = %v, want nil once the limit has passed", err)
	}
	if err := w.Drain(ctx); err != nil {
		t.Errorf("Drain = %v, want nil once the limit has passed", err)
	}
}

// TestWorker_FailedSettleEndsTheShare fails the first ack of a stream with two
// SETs due: the second is not pushed in the same round.
func TestWorker_FailedSettleEndsTheShare(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	w, queue, _, _ := e.stallingWorker(t)
	queue.ack = newStall()
	url, taken := acceptingReceiver(t)
	s := e.pushStream(t, "rp-1", url, "")
	e.enqueue(t, s.ID, s.ClientID, "jti-1", 0, testNow)
	e.enqueue(t, s.ID, s.ClientID, "jti-2", 0, testNow)
	if _, _, err := w.RunOnce(t.Context(), testNow); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if got := taken.Load(); got != 1 {
		t.Errorf("SETs pushed = %d, want 1", got)
	}
	if got := len(e.claimAt(t, testNow.Add(workerLease))); got != 2 {
		t.Errorf("SETs due once the lease ends = %d, want 2", got)
	}
}

// TestWorker_BeginsNoSETLateInTheLease ends the time a round may begin a SET in
// before the first one: none is pushed, and all come back with their lease.
func TestWorker_BeginsNoSETLateInTheLease(t *testing.T) {
	t.Parallel()
	if workerSETTime < 2*workerStoreTimeout+workerPushTimeout || workerSETTime >= workerLease {
		t.Errorf("workerSETTime = %v, want the time of one SET and less than the lease", workerSETTime)
	}
	e := newWorkerEnv(t)
	w, _, _, log := e.stallingWorker(t)
	w.beginWithin = 0
	url, taken := acceptingReceiver(t)
	s := e.pushStream(t, "rp-1", url, "")
	e.enqueue(t, s.ID, s.ClientID, "jti-1", 0, testNow)
	if _, _, err := w.RunOnce(t.Context(), testNow); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if got := taken.Load(); got != 0 {
		t.Errorf("SETs pushed = %d, want none", got)
	}
	if got := log.count("ran too long"); got != 1 {
		t.Errorf("the round logged %d lines about its length, want 1", got)
	}
	if got := len(e.claimAt(t, testNow.Add(workerLease))); got != 1 {
		t.Errorf("SETs due once the lease ends = %d, want 1", got)
	}
}

// TestWorker_CountsASlowClaimTowardsTheLease claims for longer than a round may
// begin SETs: the lease has run meanwhile, so none is pushed.
func TestWorker_CountsASlowClaimTowardsTheLease(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	if want := workerLease - workerSETTime; e.w.beginWithin != want {
		t.Errorf("a new worker begins SETs for %v, want %v", e.w.beginWithin, want)
	}
	w, queue, _, _ := e.stallingWorker(t)
	w.beginWithin = 20 * time.Millisecond
	w.events = &faultyQueue{SSFEventStore: queue, claim: func() { time.Sleep(5 * w.beginWithin) }}
	url, taken := acceptingReceiver(t)
	s := e.pushStream(t, "rp-1", url, "")
	e.enqueue(t, s.ID, s.ClientID, "jti-1", 0, testNow)
	if _, _, err := w.RunOnce(t.Context(), testNow); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if got := taken.Load(); got != 0 {
		t.Errorf("SETs pushed = %d, want none", got)
	}
}

// TestWorker_FailedAckOfADeletedStreamEndsTheShare drops the SETs of a stream
// that is gone. The store refuses the first, and the second is left as well.
func TestWorker_FailedAckOfADeletedStreamEndsTheShare(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	e.enqueue(t, "stream-gone", "rp-gone", "jti-1", 0, testNow)
	e.enqueue(t, "stream-gone", "rp-gone", "jti-2", 0, testNow)
	e.w.events = &faultyQueue{SSFEventStore: e.st.SSFEvents(), ackErr: errors.New("ack refused")}
	e.runOnce(t, testNow)
	if got := len(e.claimAt(t, testNow.Add(workerLease))); got != 2 {
		t.Errorf("SETs due once the lease ends = %d, want 2", got)
	}
}
