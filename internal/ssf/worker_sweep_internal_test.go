package ssf

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// partialSweep deletes some events and then fails: with err, or by running out
// of time when err is nil.
type partialSweep struct {
	store.SSFEventStore
	deleted int
	err     error
}

func (q *partialSweep) DeleteExpired(ctx context.Context, _ time.Time) (int, error) {
	if q.err != nil {
		return q.deleted, q.err
	}
	<-ctx.Done()
	return q.deleted, ctx.Err()
}

func TestWorker_SweepCutShortIsAnErrorOnlyWithoutProgress(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		queue partialSweep
		want  string // level and count of the one line
		again bool
	}{
		"out of time with progress":    {partialSweep{deleted: 500}, "level=WARN deleted=500", true},
		"out of time without progress": {partialSweep{}, "level=ERROR deleted=0", false},
		"a step failed":                {partialSweep{deleted: 500, err: errors.New("disk full")}, "level=ERROR deleted=500", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, _, _, log := newWorkerEnv(t).stallingWorker(t)
			w.events = &tc.queue
			if tc.queue.err != nil {
				w.sweepTimeout = time.Minute
			}
			if again := w.deleteExpired(t.Context(), testNow, false); again != tc.again {
				t.Errorf("goes on = %t, want %t", again, tc.again)
			}
			got := log.buf.String()
			for field := range strings.FieldsSeq(tc.want) {
				if !strings.Contains(got, field) {
					t.Errorf("log %q lacks %s", got, field)
				}
			}
			if n := strings.Count(got, "\n"); n != 1 {
				t.Errorf("logged %d lines, want 1: %s", n, got)
			}
		})
	}
}

// backlogQueue holds expired events and deletes step of them per call before
// the call runs out of time. It records the calls of the loop.
type backlogQueue struct {
	store.SSFEventStore

	mu      sync.Mutex
	expired int
	step    int
	fail    error         // of the second sweep, which deletes nothing
	slow    bool          // an hour passes in each claim while a backlog is left
	hours   time.Duration // that passed so
	calls   []string
	limits  []time.Duration // of the sweeps
}

func (q *backlogQueue) DeleteExpired(ctx context.Context, _ time.Time) (int, error) {
	deadline, _ := ctx.Deadline()
	q.mu.Lock()
	q.calls = append(q.calls, "sweep")
	q.limits = append(q.limits, time.Until(deadline))
	if q.fail != nil && len(q.limits) == 2 {
		defer q.mu.Unlock()
		return 0, q.fail
	}
	n := min(q.step, q.expired)
	q.expired -= n
	left := q.expired
	q.mu.Unlock()
	if left == 0 {
		return n, nil
	}
	<-ctx.Done()
	return n, ctx.Err()
}

func (q *backlogQueue) ClaimDue(ctx context.Context, now time.Time, n, perStream int, lease time.Duration) ([]*store.SSFEvent, error) {
	q.mu.Lock()
	q.calls = append(q.calls, "claim")
	if q.slow && q.expired > 0 {
		q.hours += time.Hour
	}
	q.mu.Unlock()
	return q.SSFEventStore.ClaimDue(ctx, now, n, perStream, lease)
}

// Now is the clock of the loop.
func (q *backlogQueue) Now() time.Time {
	q.mu.Lock()
	defer q.mu.Unlock()
	return testNow.Add(q.hours)
}

// waitForClaims returns once n claims followed the last sweep.
func (q *backlogQueue) waitForClaims(t *testing.T, n int) {
	t.Helper()
	for deadline := time.After(10 * time.Second); ; {
		q.mu.Lock()
		last := len(q.calls) - 1
		for last >= 0 && q.calls[last] == "claim" {
			last--
		}
		quiet := len(q.calls) - 1 - last
		q.mu.Unlock()
		if last >= 0 && quiet >= n {
			return
		}
		select {
		case <-deadline:
			t.Fatal("the loop never went quiet")
		case <-time.After(time.Millisecond):
		}
	}
}

// TestWorker_ResumesASweepCutShort gives the worker a backlog of four sweeps
// while its clock stands still, so no hour passes, or while each claim takes an
// hour, so the hourly sweep is due as well. The rounds that follow drain it,
// each after its claims and within the shorter limit.
func TestWorker_ResumesASweepCutShort(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		fail  error
		slow  bool
		calls []string // up to the claims after the last sweep
		left  int
		lines map[string]int
	}{
		"drains the backlog": {
			nil, false,
			[]string{"sweep", "claim", "claim", "sweep", "claim", "sweep", "claim", "sweep", "claim"},
			0,
			map[string]int{"level=WARN": 1, "level=ERROR": 0},
		},
		"a resumed sweep stands in for the hourly one": {
			nil, true,
			[]string{"sweep", "claim", "claim", "sweep", "claim", "sweep", "claim", "sweep", "claim"},
			0,
			map[string]int{"level=WARN": 1, "level=ERROR": 0},
		},
		"a sweep that deletes nothing waits for the hour": {
			errors.New("disk full"), false,
			[]string{"sweep", "claim", "claim", "sweep", "claim"},
			1500,
			map[string]int{"level=WARN": 1, "level=ERROR": 1},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newWorkerEnv(t)
			w, _, _, log := e.stallingWorker(t)
			queue := &backlogQueue{SSFEventStore: e.st.SSFEvents(), expired: 2000, step: 500, fail: tc.fail, slow: tc.slow}
			w.events, w.clock = queue, queue
			w.sweepTimeout, w.resumeTimeout = 300*time.Millisecond, 20*time.Millisecond
			w.Start(t.Context())
			t.Cleanup(w.Stop)
			queue.waitForClaims(t, 20)
			w.Stop()
			if err := w.Drain(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := queue.calls[:len(tc.calls)]; !slices.Equal(got, tc.calls) || queue.expired != tc.left {
				t.Errorf("calls = %v with %d left, want %v and %d", got, queue.expired, tc.calls, tc.left)
			}
			if n := strings.Count(strings.Join(queue.calls, " "), "sweep"); n != len(queue.limits) || n != strings.Count(strings.Join(tc.calls, " "), "sweep") {
				t.Errorf("%d sweeps, want those of %v", n, tc.calls)
			}
			for i, limit := range queue.limits {
				if i > 0 && limit > w.resumeTimeout {
					t.Errorf("resumed sweep %d had %v, want %v at most: it holds up the pushes", i, limit, w.resumeTimeout)
				}
			}
			for line, want := range tc.lines {
				if n := log.count(line); n != want {
					t.Errorf("%d lines at %s, want %d: %s", n, line, want, log.buf.String())
				}
			}
		})
	}
}

// TestWorker_StopIsNoErrorOfTheSweep stops the worker during a sweep. That is
// no fault of the store, and nothing goes on afterwards.
func TestWorker_StopIsNoErrorOfTheSweep(t *testing.T) {
	t.Parallel()
	for _, deleted := range []int{0, 500} {
		w, _, _, log := newWorkerEnv(t).stallingWorker(t)
		w.events, w.sweepTimeout = &partialSweep{deleted: deleted}, time.Minute
		ctx, stop := context.WithCancel(t.Context())
		stop()
		if w.deleteExpired(ctx, testNow, false) || log.buf.Len() != 0 {
			t.Errorf("a stop after %d deleted: log %q, want nothing", deleted, log.buf.String())
		}
	}
}

// TestWorker_ResumedSweepDelaysAPushByATick pins the limit a new worker has.
func TestWorker_ResumedSweepDelaysAPushByATick(t *testing.T) {
	t.Parallel()
	if w := newWorkerEnv(t).w; w.resumeTimeout <= 0 || w.resumeTimeout > w.interval {
		t.Errorf("a resumed sweep may take %v, want at most the interval of %v", w.resumeTimeout, w.interval)
	}
}
