package registrationendpoint

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/backchannel"
	"github.com/libraz/go-oidc-provider/internal/keys"
	"github.com/libraz/go-oidc-provider/op/store"
)

type auditRecorder struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *auditRecorder) Emit(_ context.Context, ev audit.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

// TestDelete_AuditsSubjectsBeyondTheLogoutLimit deletes a client with more
// subjects than one deletion notifies.
func TestDelete_AuditsSubjectsBeyondTheLogoutLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, st := newHangupStore(t)
	client, err := st.GetClient(ctx, hangupClientID)
	if err != nil {
		t.Fatal(err)
	}
	client.BackchannelLogoutURI = "https://rp.example.com/logout"
	if err := st.UpdateClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"alice", "bob"} {
		if err := st.Grants().Save(ctx, &store.Grant{ID: "g-" + sub, Subject: sub, ClientID: hangupClientID}); err != nil {
			t.Fatal(err)
		}
	}
	key, err := keys.GenerateES256("sig")
	if err != nil {
		t.Fatal(err)
	}
	rec := &auditRecorder{}
	coord, err := backchannel.NewCoordinator(backchannel.Config{
		Issuer: hangupIssuer, Signing: backchannel.SigningKey{KeyID: key.KeyID, Signer: key.Signer},
		Clients: st.Clients(), Grants: st.Grants().(store.GrantClientLister), Emitter: rec,
		Deliverer: backchannel.DelivererFunc(func(context.Context, backchannel.Target, string) error { return nil }),
	})
	if err != nil {
		t.Fatal(err)
	}

	w := s.serve(t, Deps{
		Backchannel: coord, GrantSubjects: st.Grants().(store.GrantSubjectLister), MaxDeleteSubjects: 1,
	}, http.MethodDelete, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("status=%d body=%s, want 204", w.Code, w.Body)
	}
	for _, ev := range rec.events {
		if ev.Name == "logout.back_channel.overflow" {
			if ev.ClientID != hangupClientID || ev.Extras["next_cursor"] == "" {
				t.Errorf("overflow event client=%q extras=%v, want the deleted client and a cursor", ev.ClientID, ev.Extras)
			}
			return
		}
	}
	t.Errorf("a subject was not notified and no overflow event says so: %+v", rec.events)
}
