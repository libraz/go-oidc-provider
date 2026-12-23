package registrationendpoint

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

var ssfTestNow = time.Date(2026, 5, 3, 0, 0, 0, 0, time.UTC)

func createStream(t *testing.T, st *inmem.Store, id string) {
	t.Helper()
	ctx := context.Background()
	if err := st.SSFStreams().Create(ctx, &store.SSFStream{
		ID: id, ClientID: hangupClientID, Status: store.SSFStreamEnabled,
		Delivery:  store.SSFDelivery{Method: store.SSFDeliveryPush, EndpointURL: "https://rp.example.com/events"},
		CreatedAt: ssfTestNow, UpdatedAt: ssfTestNow,
	}); err != nil {
		t.Errorf("Create stream: %v", err)
	}
	if err := st.SSFEvents().Enqueue(ctx, &store.SSFEvent{
		StreamID: id, JTI: "jti-" + id, Kind: store.SSFEventKindEvent,
		Claims: []byte("{}"), Delivery: store.SSFDeliveryPush, NextAttemptAt: ssfTestNow,
	}); err != nil {
		t.Errorf("Enqueue: %v", err)
	}
}

func dueEvents(t *testing.T, st *inmem.Store) int {
	t.Helper()
	due, err := st.SSFEvents().ClaimDue(context.Background(), ssfTestNow.Add(time.Hour), 10, 10, time.Minute)
	if err != nil {
		t.Fatalf("ClaimDue: %v", err)
	}
	return len(due)
}

// ssfProbe watches the stream store during a deletion.
type ssfProbe struct {
	store.SSFStreamStore
	deleteErr error
	onDelete  func()
}

func (p *ssfProbe) Delete(ctx context.Context, id string) error {
	if p.onDelete != nil {
		p.onDelete()
	}
	if p.deleteErr != nil {
		return p.deleteErr
	}
	return p.SSFStreamStore.Delete(ctx, id)
}

func (r *auditRecorder) named(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, ev := range r.events {
		if ev.Name == name && ev.ClientID == hangupClientID {
			n++
		}
	}
	return n
}

// TestDelete_RemovesTheSharedSignalsStream pins that nothing is left to push
// and that a client registered again under the id starts without a stream.
func TestDelete_RemovesTheSharedSignalsStream(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, st := newHangupStore(t)
	createStream(t, st, "stream-1")
	if n := dueEvents(t, st); n != 1 {
		t.Fatalf("due events before the deletion=%d, want 1", n)
	}
	clientAtDelete := errors.New("stream not deleted")
	probe := &ssfProbe{SSFStreamStore: st.SSFStreams(), onDelete: func() {
		_, clientAtDelete = st.GetClient(ctx, hangupClientID)
	}}
	rec := &auditRecorder{}

	w := s.serve(t, Deps{SSFStreams: probe, Audit: rec}, http.MethodDelete, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("status=%d body=%s, want 204", w.Code, w.Body)
	}
	if clientAtDelete != nil {
		t.Errorf("client while its stream was deleted: %v, want it still registered", clientAtDelete)
	}
	if n := rec.named("ssf.stream.deleted"); n != 1 {
		t.Errorf("ssf.stream.deleted events=%d, want 1", n)
	}
	if _, more, err := st.SSFEvents().Pending(ctx, "stream-1", 10); err != nil || more {
		t.Errorf("Pending: more=%v err=%v", more, err)
	}
	if evs, _, _ := st.SSFEvents().Pending(ctx, "stream-1", 10); len(evs) != 0 {
		t.Errorf("%d events still queued for the deleted client", len(evs))
	}
	if err := st.RegisterClient(ctx, &store.Client{ID: hangupClientID}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SSFStreams().GetByClient(ctx, hangupClientID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("stream of the client registered again: err=%v, want ErrNotFound", err)
	}
}

// createDuringDelete adds a stream while the client row is being deleted, as
// a receiver whose request was already authorized can.
type createDuringDelete struct {
	store.ClientRegistry
	create func()
}

func (c *createDuringDelete) DeleteClient(ctx context.Context, id string) error {
	c.create()
	return c.ClientRegistry.DeleteClient(ctx, id)
}

func TestDelete_RemovesAStreamCreatedMeanwhile(t *testing.T) {
	t.Parallel()
	s, st := newHangupStore(t)
	s.ClientRegistry = &createDuringDelete{ClientRegistry: s.ClientRegistry, create: func() { createStream(t, st, "stream-late") }}

	w := s.serve(t, Deps{SSFStreams: st.SSFStreams()}, http.MethodDelete, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("status=%d body=%s, want 204", w.Code, w.Body)
	}
	if _, err := st.SSFStreams().GetByClient(context.Background(), hangupClientID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("stream created during the deletion: err=%v, want ErrNotFound", err)
	}
	if n := dueEvents(t, st); n != 0 {
		t.Errorf("%d events still queued for the deleted client", n)
	}
}

// TestDelete_StreamFailureKeepsTheRegistration: the client must not go while
// its stream stays, so the RP gets an error and can retry.
func TestDelete_StreamFailureKeepsTheRegistration(t *testing.T) {
	t.Parallel()
	s, st := newHangupStore(t)
	createStream(t, st, "stream-1")
	probe := &ssfProbe{SSFStreamStore: st.SSFStreams(), deleteErr: errors.New("backend down")}
	rec := &auditRecorder{}

	w := s.serve(t, Deps{SSFStreams: probe, Audit: rec}, http.MethodDelete, "")
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s, want 500", w.Code, w.Body)
	}
	if _, err := st.GetClient(context.Background(), hangupClientID); err != nil {
		t.Errorf("client after the failure: %v, want it still registered", err)
	}
	if n := rec.named("dcr.cascade.ssf_stream_delete_failed"); n != 1 {
		t.Errorf("failure events=%d, want 1", n)
	}

	probe.deleteErr = nil
	if w := s.serve(t, Deps{SSFStreams: probe, Audit: rec}, http.MethodDelete, ""); w.Code != http.StatusNoContent {
		t.Fatalf("retry status=%d body=%s, want 204", w.Code, w.Body)
	}
}
