package authorizeendpoint

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/op/store"
)

// conflictingInteractions loses every CAS and reports current on reload,
// whatever its expiry.
type conflictingInteractions struct {
	store.InteractionStoreCAS
	current *store.Interaction
}

func (conflictingInteractions) CompareAndSwap(context.Context, *store.Interaction, *store.Interaction) error {
	return store.ErrConflict
}

func (s conflictingInteractions) Find(context.Context, string) (*store.Interaction, error) {
	return s.current, nil
}

// TestReloadAfterConflict_JudgesStoredExpiryItself pins that the loser of a
// write race does not resume a record whose lifetime is over.
func TestReloadAfterConflict_JudgesStoredExpiryItself(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	won := authorize.RequestState{Completion: &authorize.CompletionIntent{Version: completionIntentVersion}}
	raw, err := authorize.MarshalState(won)
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	reloads := []struct {
		name string
		run  func(deps resolved, rec *store.Interaction) error
		live error
	}{
		{"chain state", func(deps resolved, rec *store.Interaction) error {
			_, _, err := persistAuthnState(context.Background(), deps, rec, authorize.RequestState{}, authn.State{}, "", now)
			return err
		}, store.ErrConflict},
		{"completion intent", func(deps resolved, rec *store.Interaction) error {
			_, _, err := persistCompletionIntent(context.Background(), deps, rec, authorize.RequestState{}, won.Completion)
			return err
		}, nil},
	}
	for _, stored := range []struct {
		name      string
		expiresAt time.Time
		refused   bool
	}{
		{"zero", time.Time{}, true},
		{"past", now.Add(-time.Second), true},
		{"at the instant", now, true},
		{"future", now.Add(time.Second), false},
	} {
		for _, reload := range reloads {
			t.Run(stored.name+"/"+reload.name, func(t *testing.T) {
				t.Parallel()

				rec := &store.Interaction{ID: "interaction", RawState: raw, ExpiresAt: stored.expiresAt}
				err := reload.run(resolved{Deps: Deps{
					Clock:        fixedAuthorizeClock(now),
					Interactions: conflictingInteractions{current: rec},
				}}, rec)
				want := reload.live
				if stored.refused {
					want = store.ErrNotFound
				}
				if !errors.Is(err, want) {
					t.Fatalf("err=%v want %v", err, want)
				}
			})
		}
	}
}
