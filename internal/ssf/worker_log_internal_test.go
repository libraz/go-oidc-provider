package ssf

import (
	"context"
	"testing"
	"time"
)

// TestWorker_StopIsNoErrorOfTheStreamRead stops the worker while it reads the
// stream of a claimed SET.
func TestWorker_StopIsNoErrorOfTheStreamRead(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	w, _, streams, log := e.stallingWorker(t)
	w.storeTimeout = time.Minute
	streams.get = newStall()
	url, taken := acceptingReceiver(t)
	s := e.pushStream(t, "rp-1", url, "")
	e.enqueue(t, s.ID, s.ClientID, "jti-1", 0, testNow)

	w.Start(t.Context())
	select {
	case <-streams.get.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the stream was never read")
	}
	w.Stop()
	drain, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := w.Drain(drain); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if n := log.count("level="); n != 0 || taken.Load() != 0 {
		t.Errorf("%d log lines and %d pushes after Stop, want none: %s", n, taken.Load(), log.buf.String())
	}
}
