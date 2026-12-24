package ssf

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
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

// TestWorker_FailedRescheduleNamesThePushFailureToo fails a push and then the
// write of its retry: the log names both faults.
func TestWorker_FailedRescheduleNamesThePushFailureToo(t *testing.T) {
	t.Parallel()
	e := newWorkerEnv(t)
	w, queue, _, log := e.stallingWorker(t)
	w.audit = audit.LogCause(w.logger, e.rec)
	queue.reschedule = newStall()
	_, receiver := newWorkerReceiver(t, http.StatusServiceUnavailable, "")
	s := e.pushStream(t, "rp-1", receiver.URL, "")
	e.enqueue(t, s.ID, s.ClientID, "jti-1", 0, testNow)

	if _, _, err := w.RunOnce(t.Context(), testNow); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	for _, line := range []string{
		`level=WARN msg="security event token push failed" client_id=rp-1 failure_stage=`,
		`level=ERROR msg="ssf: reschedule SET"`,
	} {
		if n := log.count(line); n != 1 {
			t.Errorf("%d lines %q, want 1: %s", n, line, log.buf.String())
		}
	}
	if n := log.count(": 503"); n != 1 {
		t.Errorf("the status of the push is named %d times, want once: %s", n, log.buf.String())
	}
}
