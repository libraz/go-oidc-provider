package op

import (
	"context"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/ssf"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// cancelAwareEvents refuses an enqueue whose context has ended, as a
// networked backend does.
type cancelAwareEvents struct{ store.SSFEventStore }

func (e cancelAwareEvents) Enqueue(ctx context.Context, ev *store.SSFEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return e.SSFEventStore.Enqueue(ctx, ev)
}

// TestSSFAuditDecorator_PublishesAfterTheRequestEnds requires a session
// that was destroyed to reach the receiver even though the browser hung
// up: nothing enqueues the SET a second time.
func TestSSFAuditDecorator_PublishesAfterTheRequestEnds(t *testing.T) {
	t.Parallel()

	st := inmem.New()
	ctx := t.Context()
	const clientID, streamID = "receiver", "stream-1"
	if err := st.RegisterClient(ctx, &store.Client{ID: clientID}); err != nil {
		t.Fatalf("register client: %v", err)
	}
	if err := st.Grants().Save(ctx, &store.Grant{ID: "g", Subject: "alice", ClientID: clientID}); err != nil {
		t.Fatalf("save grant: %v", err)
	}
	if err := st.SSFStreams().Create(ctx, &store.SSFStream{
		ID: streamID, ClientID: clientID, Status: store.SSFStreamEnabled,
		Delivery:        store.SSFDelivery{Method: store.SSFDeliveryPoll},
		EventsDelivered: []string{string(ssf.EventSessionRevoked)},
	}); err != nil {
		t.Fatalf("create stream: %v", err)
	}
	grants, ok := st.Grants().(store.GrantClientLister)
	if !ok {
		t.Fatal("inmem grant store does not list clients by subject")
	}
	tx, err := ssf.New(ssf.Deps{
		Issuer: "https://op.example.test", Streams: st.SSFStreams(),
		Events: cancelAwareEvents{st.SSFEvents()}, Grants: grants, Clients: st.Clients(),
	})
	if err != nil {
		t.Fatalf("ssf.New: %v", err)
	}

	gone, cancel := context.WithCancel(ctx)
	cancel()
	ssfAuditDecorator{next: audit.Discard(), tx: tx}.Emit(gone, audit.Event{
		Name: string(auditevent.AuditSessionDestroyed), ActorID: "alice",
	})

	queued, _, err := st.SSFEvents().Pending(ctx, streamID, 10)
	if err != nil {
		t.Fatalf("pending: %v", err)
	}
	if len(queued) != 1 {
		t.Errorf("queued SETs = %d, want 1", len(queued))
	}
}
