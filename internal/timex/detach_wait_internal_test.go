package timex

import (
	"testing"
	"testing/synctest"
)

// TestDetached_WaitSeesTheNextSection ends the last section and starts another
// before a blocked Wait gets to run. The lock is held across both, so Wait
// cannot look in between.
func TestDetached_WaitSeesTheNextSection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var d Detached
		d.enter()
		waited := make(chan error, 1)
		go func() { waited <- d.Wait(t.Context()) }()
		synctest.Wait()

		d.mu.Lock()
		close(d.idle)
		d.idle = make(chan struct{})
		d.mu.Unlock()
		synctest.Wait()
		select {
		case err := <-waited:
			t.Fatalf("Wait = %v while the next section is open", err)
		default:
		}

		d.leave()
		synctest.Wait()
		if err := <-waited; err != nil {
			t.Errorf("Wait = %v, want nil", err)
		}
	})
}
