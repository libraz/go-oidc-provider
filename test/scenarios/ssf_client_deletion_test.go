package scenarios_test

import (
	"context"
	"errors"
	"net/http"
	"path"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestScenario_SSF_029_ClientDeletionRemovesStream deletes a dynamically
// registered receiver that has an undelivered SET.
//
// Spec: RFC 7592 §2.3 / SSF 1.0 §8.1.1.5.
func TestScenario_SSF_029_ClientDeletionRemovesStream(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tk := newSSFProvider(t, op.WithDynamicRegistration(op.DynamicRegistration{}))
	created := rmRegisterClient(t, tk, nil)
	clientID := path.Base(created.registrationClientURI)
	stream := &store.SSFStream{
		ID: "stream-dcr", ClientID: clientID, Status: store.SSFStreamEnabled,
		Delivery:        store.SSFDelivery{Method: store.SSFDeliveryPoll},
		EventsRequested: []string{ssfEvCredentialChange}, EventsDelivered: []string{ssfEvCredentialChange},
	}
	if err := tk.Store.SSFStreams().Create(ctx, stream); err != nil {
		t.Fatalf("seed stream: %v", err)
	}
	ssfSeedGrant(t, tk, "alice", clientID)
	ssfEmitCredentialChange(t, tk, "alice")
	if queued, _, err := tk.Store.SSFEvents().Pending(ctx, stream.ID, 10); err != nil || len(queued) != 1 {
		t.Fatalf("queued before the deletion = %d err=%v, want 1", len(queued), err)
	}

	resp := rmManage(t, tk, http.MethodDelete, created.registrationClientURI, created.registrationAccessToken, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status=%d, want 204", resp.StatusCode)
	}
	if queued, _, err := tk.Store.SSFEvents().Pending(ctx, stream.ID, 10); err != nil || len(queued) != 0 {
		t.Errorf("queued after the deletion = %d err=%v, want none", len(queued), err)
	}
	if err := tk.Store.RegisterClient(ctx, &store.Client{ID: clientID}); err != nil {
		t.Fatalf("register the id again: %v", err)
	}
	if _, err := tk.Store.SSFStreams().GetByClient(ctx, clientID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("stream of the re-registered client: err=%v, want ErrNotFound", err)
	}
}
