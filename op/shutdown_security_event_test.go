package op_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// heldAudit holds the first record of the event name until release is closed.
type heldAudit struct {
	name             string
	held             *atomic.Bool
	entered, release chan struct{}
}

func (h heldAudit) Enabled(context.Context, slog.Level) bool { return true }
func (h heldAudit) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h heldAudit) WithGroup(string) slog.Handler            { return h }

func (h heldAudit) Handle(_ context.Context, r slog.Record) error {
	r.Attrs(func(a slog.Attr) bool {
		if a.Value.String() == h.name && !h.held.Swap(true) {
			close(h.entered)
			<-h.release
		}
		return true
	})
	return nil
}

// ssfReceiverStore returns a store in which alice holds a grant with a
// receiver whose stream takes ev the way delivery says.
func ssfReceiverStore(t *testing.T, delivery store.SSFDelivery, ev string) *inmem.Store {
	t.Helper()
	st := inmem.New()
	ctx := t.Context()
	if err := st.RegisterClient(ctx, &store.Client{ID: "receiver"}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	if err := st.Grants().Save(ctx, &store.Grant{ID: "g", Subject: "alice", ClientID: "receiver"}); err != nil {
		t.Fatalf("Save grant: %v", err)
	}
	if err := st.SSFStreams().Create(ctx, &store.SSFStream{
		ID: "stream-1", ClientID: "receiver", Status: store.SSFStreamEnabled,
		Delivery: delivery, EventsDelivered: []string{ev},
	}); err != nil {
		t.Fatalf("Create stream: %v", err)
	}
	return st
}

func shutdownIn(p *op.Provider, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return p.Shutdown(ctx)
}

// TestShutdown_WaitsForTheEventsOfAProviderCall holds the audit record a
// Provider method owes for a queued SET. The caller's context has no Provider
// in it, and Shutdown waits for the record all the same.
func TestShutdown_WaitsForTheEventsOfAProviderCall(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		event string
		call  func(context.Context, *op.Provider) error
	}{
		"EmitSecurityEvent": {ssfEventCredentialChange, func(ctx context.Context, p *op.Provider) error {
			return p.EmitSecurityEvent(ctx, op.CredentialChange{
				Subject: "alice", CredentialType: op.CredentialTypePassword, ChangeType: op.CredentialChangeUpdate,
			})
		}},
		"RevokeSubject": {ssfEventSessionRevoked, func(ctx context.Context, p *op.Provider) error {
			return p.RevokeSubject(ctx, "alice")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := ssfReceiverStore(t, store.SSFDelivery{Method: store.SSFDeliveryPoll}, tc.event)
			held := heldAudit{"ssf.set.enqueued", &atomic.Bool{}, make(chan struct{}), make(chan struct{})}
			provider, err := newSSFProvider(t, ssfOptions(t, st, true, op.WithAuditLogger(slog.New(held))))
			if err != nil {
				t.Fatalf("op.New: %v", err)
			}
			called := make(chan error, 1)
			go func() { called <- tc.call(context.Background(), provider) }()
			select {
			case <-held.entered:
			case <-time.After(20 * time.Second):
				t.Fatal("no SET was queued")
			}
			if err := shutdownIn(provider, 100*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Shutdown while the record is written = %v, want context.DeadlineExceeded", err)
			}
			close(held.release)
			if err := <-called; err != nil {
				t.Errorf("%s = %v", name, err)
			}
			if err := shutdownIn(provider, 20*time.Second); err != nil {
				t.Errorf("Shutdown afterwards = %v, want nil", err)
			}
		})
	}
}

// ackStalledStore never answers the ack of a SET before its context ends.
type ackStalledStore struct {
	*inmem.Store
	entered chan struct{}
}

func (s ackStalledStore) SSFEvents() store.SSFEventStore {
	return ackStalledEvents{s.Store.SSFEvents(), s.entered}
}

type ackStalledEvents struct {
	store.SSFEventStore
	entered chan struct{}
}

func (e ackStalledEvents) Ack(ctx context.Context, _ string, _ []string) error {
	select {
	case e.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return ctx.Err()
}

// TestShutdown_EndsWithAStalledAck shuts down while the store holds the ack of
// a pushed SET: Shutdown waits for the write, whose limit ends it.
func TestShutdown_EndsWithAStalledAck(t *testing.T) {
	t.Parallel()
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer receiver.Close()
	st := ackStalledStore{
		ssfReceiverStore(t, store.SSFDelivery{Method: store.SSFDeliveryPush, EndpointURL: receiver.URL}, ssfEventSessionRevoked),
		make(chan struct{}, 1),
	}
	provider, err := newSSFProvider(t, ssfOptions(t, st, true, op.WithAllowInsecureOutboundForDev(op.OutboundSharedSignals)))
	if err != nil {
		t.Fatalf("op.New: %v", err)
	}
	if err := provider.RevokeSubject(t.Context(), "alice"); err != nil {
		t.Fatalf("RevokeSubject: %v", err)
	}
	select {
	case <-st.entered:
	case <-time.After(30 * time.Second):
		t.Fatal("no SET was pushed and acked")
	}
	if err := shutdownIn(provider, 100*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Shutdown with the ack held = %v, want context.DeadlineExceeded", err)
	}
	if err := shutdownIn(provider, 20*time.Second); err != nil {
		t.Errorf("Shutdown = %v, want nil once the limit of the ack has passed", err)
	}
}

// claimHeldStore answers the first claim of the push worker once release is
// closed, whatever happens to the context of the call.
type claimHeldStore struct {
	*inmem.Store
	entered, release chan struct{}
	held             *atomic.Bool
}

func (s claimHeldStore) SSFEvents() store.SSFEventStore {
	return claimHeldEvents{s.Store.SSFEvents(), s}
}

type claimHeldEvents struct {
	store.SSFEventStore
	st claimHeldStore
}

func (e claimHeldEvents) ClaimDue(ctx context.Context, now time.Time, n, perStream int, lease time.Duration) ([]*store.SSFEvent, error) {
	if !e.st.held.Swap(true) {
		close(e.st.entered)
		<-e.st.release
	}
	return e.SSFEventStore.ClaimDue(ctx, now, n, perStream, lease)
}

// TestShutdown_WaitsForTheWorkerLoop shuts down while the push worker is inside
// a store call that ignores its context: Shutdown does not report the store as
// free before the call returns.
func TestShutdown_WaitsForTheWorkerLoop(t *testing.T) {
	t.Parallel()
	st := claimHeldStore{inmem.New(), make(chan struct{}), make(chan struct{}), &atomic.Bool{}}
	provider, err := newSSFProvider(t, ssfOptions(t, st, true))
	if err != nil {
		t.Fatalf("op.New: %v", err)
	}
	select {
	case <-st.entered:
	case <-time.After(30 * time.Second):
		t.Fatal("the worker never claimed")
	}
	if err := shutdownIn(provider, 100*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Shutdown with the claim held = %v, want context.DeadlineExceeded", err)
	}
	close(st.release)
	if err := shutdownIn(provider, 20*time.Second); err != nil {
		t.Errorf("Shutdown = %v, want nil once the claim returned", err)
	}
}
