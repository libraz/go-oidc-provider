package ssf

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// answeringStreams answers a lookup by ID, and the list of active streams,
// with what a store that takes two keys for one, or that returns nil, would.
type answeringStreams struct {
	store.SSFStreamStoreCAS

	get    map[string]*store.SSFStream // what Get returns for an ID
	active []*store.SSFStream          // what ListActive returns ahead of its own
	swap   error                       // what the first CompareAndSwap returns
}

func (s *answeringStreams) Get(ctx context.Context, id string) (*store.SSFStream, error) {
	if other, ok := s.get[id]; ok {
		return other, nil
	}
	return s.SSFStreamStoreCAS.Get(ctx, id)
}

func (s *answeringStreams) ListActive(ctx context.Context) ([]*store.SSFStream, error) {
	own, err := s.SSFStreamStoreCAS.ListActive(ctx)
	return append(slices.Clone(s.active), own...), err
}

func (s *answeringStreams) CompareAndSwap(ctx context.Context, previous, next *store.SSFStream, notice *store.SSFEvent) error {
	if err := s.swap; err != nil {
		s.swap = nil
		return err
	}
	return s.SSFStreamStoreCAS.CompareAndSwap(ctx, previous, next, notice)
}

func answering(t *testing.T, streams store.SSFStreamStore) *answeringStreams {
	t.Helper()
	cas, ok := streams.(store.SSFStreamStoreCAS)
	if !ok {
		t.Fatalf("%T has no compare-and-swap", streams)
	}
	return &answeringStreams{SSFStreamStoreCAS: cas, get: map[string]*store.SSFStream{}}
}

// answeringEvents puts extra ahead of what the queue returns.
type answeringEvents struct {
	store.SSFEventStore

	extra    []*store.SSFEvent
	only     bool // return extra alone
	conflict bool // refuse the next Enqueue as built from a stale stream
}

func (s *answeringEvents) Pending(ctx context.Context, streamID string, n int) ([]*store.SSFEvent, bool, error) {
	if s.only {
		return s.extra, true, nil
	}
	own, more, err := s.SSFEventStore.Pending(ctx, streamID, n)
	return append(slices.Clone(s.extra), own...), more, err
}

func (s *answeringEvents) Enqueue(ctx context.Context, ev *store.SSFEvent) error {
	if s.conflict {
		s.conflict = false
		return store.ErrConflict
	}
	return s.SSFEventStore.Enqueue(ctx, ev)
}

// TestPollLeavesOutTheEventsOfAnotherStream: a receiver gets its own SETs and
// never one of another, and a page without any of its own is a fault.
func TestPollLeavesOutTheEventsOfAnotherStream(t *testing.T) {
	t.Parallel()
	f := newMgmtFixture(t)
	own := seedStream(t, f.st, mgmtClientA, store.SSFStreamEnabled, store.SSFDeliveryPoll)
	other := seedStream(t, f.st, mgmtClientB, store.SSFStreamEnabled, store.SSFDeliveryPoll)
	jtis := pollEnqueue(t, f, own, 2)
	pollEnqueue(t, f, other, 1)
	events := &answeringEvents{SSFEventStore: f.h.events, extra: append(pendingEvents(t, f.st, other.ID), nil)}
	f.h.events = events

	if got := pollKeys(f.poll(t, own.ID, `{"returnImmediately":true}`)); !slices.Equal(got, jtis) {
		t.Errorf("sets = %v, want %v", got, jtis)
	}
	events.only = true
	for _, body := range []string{`{"returnImmediately":true}`, `{"maxEvents":0}`} {
		w := f.do(t, mgmtScopeRead, http.MethodPost, pollTarget(own.ID), body)
		mgmtWantStatus(t, w, http.StatusInternalServerError)
	}
	if left := pendingEvents(t, f.st, other.ID); len(left) != 1 {
		t.Errorf("the other stream has %d SETs left, want 1", len(left))
	}
}

// TestWorkerKeepsASETWhoseStreamComesBackAsAnother: the SET goes to nobody
// else's endpoint and is not dropped either.
func TestWorkerKeepsASETWhoseStreamComesBackAsAnother(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	var pushed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pushed.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)
	own := e.pushStream(t, "rp-1", srv.URL, "")
	other := e.pushStream(t, "rp-2", srv.URL, "Bearer of-rp-2")
	e.enqueue(t, own.ID, own.ClientID, "jti-1", 0, testNow)
	streams := answering(t, e.w.streams)
	streams.get[own.ID] = other
	e.w.streams = streams

	e.runOnce(t, testNow)
	if n := pushed.Load(); n != 0 {
		t.Errorf("%d pushes to the endpoint of another stream", n)
	}
	delete(streams.get, own.ID)
	e.runOnce(t, testNow.Add(workerLease))
	if n := pushed.Load(); n != 1 {
		t.Errorf("%d pushes once the store answers right, want 1", n)
	}
}

// TestTransmitterRereadsItsOwnStream covers the read after a conflict, which
// decides what is queued or written next.
func TestTransmitterRereadsItsOwnStream(t *testing.T) {
	t.Parallel()
	st := newTestStores(t)
	tr := newTestTransmitter(t, testDeps(t, st, &recordingAudit{}))
	own := seedStream(t, st, "rp-a", store.SSFStreamEnabled, store.SSFDeliveryPoll, EventSessionRevoked)
	other := seedStream(t, st, "rp-b", store.SSFStreamDisabled, store.SSFDeliveryPoll, EventSessionRevoked)
	seedReceiver(t, st, "rp-a", "alice")
	streams, events := answering(t, tr.streams), &answeringEvents{SSFEventStore: tr.events}
	streams.get[own.ID] = other
	tr.streams, tr.events = streams, events

	// The other stream is disabled, so taking it for this one drops the SET.
	events.conflict = true
	if n, err := tr.Publish(t.Context(), EventSessionRevoked, "alice", Fields{}); err == nil || n != 0 {
		t.Errorf("Publish = %d, %v, want an error", n, err)
	}

	streams.swap = store.ErrConflict
	_, err := tr.UpdateStream(t.Context(), own, func(next *store.SSFStream) (*ControlFields, error) {
		next.Description = "changed"
		return nil, nil //nolint:nilnil // no notice
	})
	if err == nil {
		t.Error("UpdateStream went on with another stream")
	}
	if got, err := st.SSFStreams().Get(t.Context(), other.ID); err != nil || got.Description != "" {
		t.Errorf("the other stream = %+v, %v, want it unchanged", got, err)
	}
}

// TestTransmitterTakesANilStreamForNone: the callers may run on a goroutine
// of the embedder, where a panic is not recovered.
func TestTransmitterTakesANilStreamForNone(t *testing.T) {
	t.Parallel()
	st := newTestStores(t)
	tr := newTestTransmitter(t, testDeps(t, st, &recordingAudit{}))
	own := seedStream(t, st, "rp-a", store.SSFStreamEnabled, store.SSFDeliveryPoll, EventSessionRevoked)
	seedReceiver(t, st, "rp-a", "alice")
	streams, events := answering(t, tr.streams), &answeringEvents{SSFEventStore: tr.events}
	streams.active = []*store.SSFStream{nil}
	tr.streams, tr.events = streams, events

	if n, err := tr.Publish(t.Context(), EventSessionRevoked, "alice", Fields{}); err != nil || n != 1 {
		t.Errorf("Publish beside a nil stream = %d, %v, want 1", n, err)
	}
	streams.get[own.ID] = nil
	events.conflict = true
	if n, err := tr.Publish(t.Context(), EventSessionRevoked, "alice", Fields{}); err != nil || n != 0 {
		t.Errorf("Publish to a stream that is gone = %d, %v, want 0", n, err)
	}
	streams.swap = store.ErrConflict
	_, err := tr.UpdateStream(t.Context(), own, func(*store.SSFStream) (*ControlFields, error) {
		return nil, nil //nolint:nilnil // no notice
	})
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("UpdateStream = %v, want ErrNotFound", err)
	}
}
