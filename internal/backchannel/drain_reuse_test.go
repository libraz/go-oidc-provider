package backchannel_test

import (
	"context"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/backchannel"
)

// TestCoordinator_DrainWhileFanOutsKeepStarting drains from several
// goroutines while logouts keep arriving. Admitting a fan-out while a
// drain is returning must be safe.
func TestCoordinator_DrainWhileFanOutsKeepStarting(t *testing.T) {
	t.Parallel()
	coord, _, _ := newCoordinatorFixture(t, backchannel.DelivererFunc(
		func(context.Context, backchannel.Target, string) error { return nil },
	))

	ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
	defer cancel()
	stop := make(chan struct{})
	var drains sync.WaitGroup
	for range 4 {
		drains.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := coord.Drain(ctx); err != nil {
					t.Errorf("Drain: %v", err)
					return
				}
			}
		})
	}
	for range 20000 {
		coord.NotifyDetached(ctx, backchannel.Notice{Subject: "user"})
	}
	close(stop)
	drains.Wait()
	drain(t, coord)
}
