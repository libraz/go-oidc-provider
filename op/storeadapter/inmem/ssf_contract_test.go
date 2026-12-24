package inmem_test

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

func TestSSFContract(t *testing.T) {
	t.Parallel()

	contract.RunSSF(t, func(*testing.T) contract.SSFBackend {
		s := inmem.New()
		return contract.SSFBackend{Streams: s.SSFStreams(), Events: s.SSFEvents()}
	})
}

// refusingEvents starts no sweep once the context has ended, and finishes one
// it started.
type refusingEvents struct{ store.SSFEventStore }

func (e refusingEvents) DeleteExpired(ctx context.Context, now time.Time) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return e.SSFEventStore.DeleteExpired(ctx, now)
}

// TestSSFContract_SweepTheContextCannotCutShort: the contract asks for steps
// only of a delete that can end half way.
func TestSSFContract_SweepTheContextCannotCutShort(t *testing.T) {
	t.Parallel()

	contract.RunSSF(t, func(*testing.T) contract.SSFBackend {
		s := inmem.New()
		return contract.SSFBackend{Streams: s.SSFStreams(), Events: refusingEvents{s.SSFEvents()}}
	})
}
