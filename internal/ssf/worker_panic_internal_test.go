package ssf

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// acceptingReceiver takes every SET and counts them.
func acceptingReceiver(t *testing.T) (url string, taken *atomic.Int32) {
	t.Helper()
	taken = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		taken.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, taken
}

// faultyQueue runs a fault ahead of the calls of the worker's loop.
type faultyQueue struct {
	store.SSFEventStore

	claim, sweep func()
	nils         bool
	onlyNils     bool  // a full claim without a single event
	attempts     int   // added to what a claimed event says
	ackErr       error // what the first Ack returns
}

func (q *faultyQueue) Ack(ctx context.Context, streamID string, jtis []string) error {
	if err := q.ackErr; err != nil {
		q.ackErr = nil
		return err
	}
	return q.SSFEventStore.Ack(ctx, streamID, jtis)
}

func (q *faultyQueue) ClaimDue(ctx context.Context, now time.Time, n, perStream int, lease time.Duration) ([]*store.SSFEvent, error) {
	if q.claim != nil {
		q.claim()
	}
	if q.onlyNils {
		return make([]*store.SSFEvent, n), nil
	}
	evs, err := q.SSFEventStore.ClaimDue(ctx, now, n, perStream, lease)
	for _, ev := range evs {
		ev.Attempts += q.attempts
	}
	if q.nils {
		evs = slices.Concat([]*store.SSFEvent{nil}, evs, []*store.SSFEvent{nil})
	}
	return evs, err
}

func (q *faultyQueue) DeleteExpired(ctx context.Context, now time.Time) (int, error) {
	if q.sweep != nil {
		q.sweep()
	}
	return q.SSFEventStore.DeleteExpired(ctx, now)
}

// once panics on its first call only.
func once() func() {
	var called atomic.Bool
	return func() {
		if !called.Swap(true) {
			panic("first call")
		}
	}
}

func TestWorkerSkipsNilRecords(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	url, taken := acceptingReceiver(t)
	gone, live := e.pushStream(t, "rp-1", url, ""), e.pushStream(t, "rp-2", url, "")
	e.enqueue(t, gone.ID, gone.ClientID, "jti-1", 0, testNow)
	e.enqueue(t, live.ID, live.ClientID, "jti-2", 0, testNow)
	streams := answering(t, e.w.streams)
	streams.get[gone.ID] = nil
	e.w.streams, e.w.events = streams, &faultyQueue{SSFEventStore: e.w.events, nils: true}

	e.runOnce(t, testNow)
	if n := taken.Load(); n != 1 {
		t.Errorf("%d SETs delivered, want the one of the stream that exists", n)
	}
	if left := e.claimAt(t, testNow.Add(workerLease)); len(left) != 0 {
		t.Errorf("still queued: %+v", left)
	}
}

// TestWorkerAsksForNoRoundAfterNilEvents: a claim full of nil would have the
// loop call the store again without a pause.
func TestWorkerAsksForNoRoundAfterNilEvents(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	e.w.events = &faultyQueue{SSFEventStore: e.w.events, onlyNils: true}
	n, more, err := e.w.RunOnce(t.Context(), testNow)
	if err != nil || n != 0 || more {
		t.Errorf("RunOnce = %d more=%v, %v, want 0 more=false", n, more, err)
	}
}

// panickingGet panics when the stream id is read.
type panickingGet struct {
	store.SSFStreamStore

	id string
}

func (s *panickingGet) Get(ctx context.Context, id string) (*store.SSFStream, error) {
	if id == s.id {
		panic("stream store")
	}
	return s.SSFStreamStore.Get(ctx, id)
}

// TestWorkerLeavesASETWhoseStreamReadPanics: like a read error, it costs the
// SET its lease and no attempt, and the next stream is served.
func TestWorkerLeavesASETWhoseStreamReadPanics(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	url, taken := acceptingReceiver(t)
	bad, good := e.pushStream(t, "rp-1", url, ""), e.pushStream(t, "rp-2", url, "")
	e.enqueue(t, bad.ID, bad.ClientID, "jti-1", 0, testNow)
	e.enqueue(t, good.ID, good.ClientID, "jti-2", 0, testNow)
	e.w.streams = &panickingGet{SSFStreamStore: e.w.streams, id: bad.ID}

	e.runOnce(t, testNow)
	if n := taken.Load(); n != 1 {
		t.Errorf("%d SETs delivered beside the panic, want 1", n)
	}
	left := e.claimAt(t, testNow.Add(workerLease))
	if len(left) != 1 || left[0].JTI != "jti-1" || left[0].Attempts != 0 {
		t.Errorf("due after the lease = %+v, want jti-1 with no attempt spent", left)
	}
}

// TestWorkerSweepsOnceAnHour: a sweep that panics is not repeated on the next
// tick, ahead of the claims, but an hour later.
func TestWorkerSweepsOnceAnHour(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	var sweeps, claims, hours atomic.Int64
	e.w.events = &faultyQueue{
		SSFEventStore: e.w.events,
		sweep:         func() { sweeps.Add(1); panic("sweep") },
		claim:         func() { claims.Add(1) },
	}
	e.w.clock = timex.ClockFunc(func() time.Time { return testNow.Add(time.Duration(hours.Load()) * workerExpiryInterval) })
	e.w.interval = 5 * time.Millisecond
	e.w.Start(t.Context())
	t.Cleanup(e.w.Stop)
	for want := int64(1); want <= 2; want++ {
		seen := claims.Load()
		for deadline := time.After(10 * time.Second); claims.Load() < seen+5; {
			select {
			case <-deadline:
				t.Fatal("the loop stopped claiming")
			case <-time.After(time.Millisecond):
			}
		}
		if n := sweeps.Load(); n != want {
			t.Errorf("%d sweeps in hour %d, want %d", n, want, want)
		}
		hours.Add(1)
	}
}

// TestWorkerSpendsAnAttemptOnAPanic: a signer that panics costs its SET an
// attempt, the next stream is served, and the last attempt abandons the SET.
func TestWorkerSpendsAnAttemptOnAPanic(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	url, taken := acceptingReceiver(t)
	for _, client := range []string{"rp-1", "rp-2"} {
		s := e.pushStream(t, client, url, "")
		e.enqueue(t, s.ID, client, "jti-"+client, 0, testNow)
	}
	signer, first := e.w.signingKey, once()
	e.w.signingKey = func() (SigningKey, error) {
		first()
		return signer()
	}
	e.runOnce(t, testNow)
	if n := taken.Load(); n != 1 {
		t.Errorf("%d SETs delivered beside the panic, want 1", n)
	}
	retried := e.rec.named(workerEventRetried)
	if len(retried) != 1 || !errors.Is(retried[0].Cause, panicsafe.ErrPanic) {
		t.Errorf("push_retried = %+v, want one whose cause is the panic", retried)
	}
	e.runOnce(t, testNow.Add(2*time.Minute))
	if n := taken.Load(); n != 2 {
		t.Errorf("%d SETs delivered after the retry, want 2", n)
	}

	s := e.pushStream(t, "rp-3", url, "")
	e.enqueue(t, s.ID, s.ClientID, "jti-3", workerMaxRetries, testNow)
	e.w.signingKey = func() (SigningKey, error) { panic("every call") }
	e.runOnce(t, testNow)
	if got := e.rec.named(workerEventAbandoned); len(got) != 1 {
		t.Errorf("push_abandoned = %+v, want one", got)
	}
}

// TestWorkerAbandonsANegativeAttemptCount: counting on from it would index the
// backoff table below zero, or never reach the budget.
func TestWorkerAbandonsANegativeAttemptCount(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	s := e.pushStream(t, "rp-1", srv.URL, "")
	e.enqueue(t, s.ID, s.ClientID, "jti-1", 0, testNow)
	e.w.events = &faultyQueue{SSFEventStore: e.w.events, attempts: -1}

	e.runOnce(t, testNow)
	if got := e.rec.named(workerEventAbandoned); len(got) != 1 || got[0].Extras["status"] != http.StatusNotFound {
		t.Errorf("push_abandoned = %+v, want one, after the push was tried", got)
	}
}

type panickingLog struct{ slog.Handler }

func (panickingLog) Enabled(context.Context, slog.Level) bool  { return true }
func (panickingLog) Handle(context.Context, slog.Record) error { panic("log sink") }

// withPanickingLog returns a worker on queue whose log handler panics.
func (e *workerEnv) withPanickingLog(t *testing.T, queue store.SSFEventStore) *Worker {
	t.Helper()
	w, err := NewWorker(WorkerDeps{
		Events: queue, Streams: e.st.SSFStreams(), Sealer: e.sealer, SigningKey: e.w.signingKey,
		AllowInsecureForDev: true, Audit: e.rec, Clock: fixedClock(testNow), Logger: slog.New(panickingLog{}),
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	return w
}

// TestWorkerLogPanicChangesNoOutcome: the receiver took the first SET. That it
// could not be acknowledged is logged and ends the stream's share, and the
// log's panic does not turn the delivery into a failed one. Both SETs come back
// with their lease.
func TestWorkerLogPanicChangesNoOutcome(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	url, taken := acceptingReceiver(t)
	s := e.pushStream(t, "rp-1", url, "")
	e.enqueue(t, s.ID, s.ClientID, "jti-1", 0, testNow)
	e.enqueue(t, s.ID, s.ClientID, "jti-2", 0, testNow.Add(time.Second))
	e.w = e.withPanickingLog(t, &faultyQueue{SSFEventStore: e.st.SSFEvents(), ackErr: errors.New("ack refused")})

	e.runOnce(t, testNow.Add(time.Second))
	if n := taken.Load(); n != 1 {
		t.Errorf("%d SETs delivered, want 1", n)
	}
	e.runOnce(t, testNow.Add(time.Second+workerLease))
	if n := taken.Load(); n != 3 {
		t.Errorf("%d SETs delivered after the lease, want 3: the first one again, then the second", n)
	}
	if got := e.rec.named(workerEventDelivered); len(got) != 3 {
		t.Errorf("push_delivered = %+v, want three", got)
	}
	if got := e.rec.named(workerEventRetried); len(got) != 0 {
		t.Errorf("push_retried = %+v, want none", got)
	}
}

// TestWorkerLoopOutlivesPanics: a panic of the queue in one tick, with a log
// that panics as well, leaves the loop running, and the SET is delivered.
func TestWorkerLoopOutlivesPanics(t *testing.T) {
	t.Parallel()
	for name, fault := range map[string]func(*faultyQueue){
		"claim": func(q *faultyQueue) { q.claim = once() },
		"sweep": func(q *faultyQueue) { q.sweep = once() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newWorkerEnv(t)
			url, taken := acceptingReceiver(t)
			s := e.pushStream(t, "rp-1", url, "")
			e.enqueue(t, s.ID, s.ClientID, "jti-1", 0, testNow)
			queue := &faultyQueue{SSFEventStore: e.st.SSFEvents()}
			fault(queue)
			w := e.withPanickingLog(t, queue)
			w.interval = 10 * time.Millisecond
			w.Start(t.Context())
			t.Cleanup(w.Stop)
			for deadline := time.After(10 * time.Second); taken.Load() == 0; {
				select {
				case <-deadline:
					t.Fatal("the SET was not delivered")
				case <-time.After(5 * time.Millisecond):
				}
			}
		})
	}
}
