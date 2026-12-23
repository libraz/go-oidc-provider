package ssf

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// cancelOnCreate cancels a request once its stream has been stored, as a
// receiver that hangs up at that point does.
type cancelOnCreate struct {
	store.SSFStreamStore
	cancel context.CancelFunc
}

func (s *cancelOnCreate) Create(ctx context.Context, stream *store.SSFStream) error {
	defer s.cancel()
	return s.SSFStreamStore.Create(ctx, stream)
}

// ctxEvents refuses work on a cancelled context, as a database driver does.
type ctxEvents struct{ store.SSFEventStore }

func (e ctxEvents) Enqueue(ctx context.Context, ev *store.SSFEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return e.SSFEventStore.Enqueue(ctx, ev)
}

func TestMgmtCreateQueuesVerificationAfterHangUp(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := newMgmtFixture(t, func(d *HandlerDeps) {
		d.Streams = &cancelOnCreate{SSFStreamStore: d.Streams, cancel: cancel}
		d.Transmitter.events = ctxEvents{d.Transmitter.events}
	})
	r := mgmtNewRequest(http.MethodPost, mgmtStreamsPath, `{}`)
	f.authorizeRequest(t, r, mgmtJWT, f.token(t, mgmtJWT, mgmtClientA, mgmtScopeManage, nil))
	f.serve(r.WithContext(ctx))

	s, err := f.st.SSFStreams().GetByClient(context.Background(), mgmtClientA)
	if err != nil {
		t.Fatalf("GetByClient: %v", err)
	}
	if got := mgmtPendingTypes(t, f.st, s.ID); !slices.Equal(got, []string{string(EventVerification)}) {
		t.Fatalf("pending = %v, want the verification event", got)
	}
}

func TestMgmtUpdateEventsSupportedIsImmutable(t *testing.T) {
	t.Parallel()
	same, err := json.Marshal(SupportedEvents())
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, method := range []string{http.MethodPatch, http.MethodPut} {
		for _, tc := range []struct {
			name, value string
			status      int
		}{
			{"echoed", string(same), http.StatusOK},
			{"changed", `["https://example.com/other"]`, http.StatusBadRequest},
			{"not an array", `"x"`, http.StatusBadRequest},
		} {
			t.Run(method+" "+tc.name, func(t *testing.T) {
				t.Parallel()
				f := newMgmtFixture(t)
				s := f.mgmtCreate(t, `{}`)
				w := f.do(t, mgmtScopeManage, method, mgmtStreamsPath,
					fmt.Sprintf(`{"stream_id":%q,"events_supported":%s}`, s.ID, tc.value))
				mgmtWantStatus(t, w, tc.status)
			})
		}
	}
}

// TestPollDropsUnsignableEvent queues an event whose claims are not a SET:
// it is dropped and audited, and the SETs around it are still returned.
func TestPollDropsUnsignableEvent(t *testing.T) {
	t.Parallel()
	f := newMgmtFixture(t)
	s := seedStream(t, f.st, mgmtClientA, store.SSFStreamEnabled, store.SSFDeliveryPoll, EventSessionRevoked)
	bad := &store.SSFEvent{
		JTI: "bad", StreamID: s.ID, Kind: store.SSFEventKindEvent, Delivery: s.Delivery.Method,
		Claims: []byte(`{}`), NextAttemptAt: testNow, ExpiresAt: testNow.Add(eventTTL),
	}
	if err := f.st.SSFEvents().Enqueue(context.Background(), bad); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	jtis := pollEnqueue(t, f, s, 2)

	if got := pollKeys(f.poll(t, s.ID, `{"returnImmediately":true}`)); !slices.Equal(got, jtis) {
		t.Errorf("sets = %v, want %v", got, jtis)
	}
	if got := pendingEvents(t, f.st, s.ID); len(got) != len(jtis) {
		t.Errorf("%d events still queued, want %d", len(got), len(jtis))
	}
	if got := f.rec.named(workerEventAbandoned); len(got) != 1 || got[0].Extras["jti"] != "bad" {
		t.Errorf("%s events = %+v, want one for the dropped SET", workerEventAbandoned, got)
	}
}
