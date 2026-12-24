package backchannel_test

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/backchannel"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestCoordinator_NotifyClientDeletedOutlivesTheRequest deletes a client whose
// request has ended. The relying party is told all the same, a shutdown waits
// for it, and the budget covers the subject projection too.
func TestCoordinator_NotifyClientDeletedOutlivesTheRequest(t *testing.T) {
	t.Parallel()
	const budget = time.Minute
	var tracker timex.Detached
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	check := func(ctx context.Context, step string) {
		if ctx.Err() != nil {
			t.Errorf("%s got an ended context: %v", step, ctx.Err())
		}
		if at, ok := ctx.Deadline(); !ok || time.Until(at) > budget {
			t.Errorf("%s may run past the budget", step)
		}
		if tracker.Wait(ended) == nil {
			t.Errorf("a shutdown would not wait for the %s", step)
		}
	}
	_, signing := mustKey(t)
	st := inmem.New()
	coord, err := backchannel.NewCoordinator(backchannel.Config{
		Issuer:  "https://op.example.com",
		Signing: signing,
		Clients: st.Clients(),
		Grants:  st.Grants().(store.GrantClientLister),
		Deliverer: backchannel.DelivererFunc(func(ctx context.Context, _ backchannel.Target, _ string) error {
			check(ctx, "delivery")
			return nil
		}),
		SubjectProjector: func(ctx context.Context, subject string, _ *store.Client) (string, error) {
			check(ctx, "projection")
			return subject, nil
		},
		FanOutBudget: budget,
	})
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	sent, err := coord.NotifyClientDeleted(tracker.Track(ended), backchannel.ClientDeletionSnapshot{
		Client:   &store.Client{ID: "rp-deleted", BackchannelLogoutURI: "https://rp-deleted.example/logout"},
		Subjects: []string{"user-a"},
	})
	if err != nil || sent != 1 {
		t.Errorf("NotifyClientDeleted = %d, %v; want 1 delivery", sent, err)
	}
}
