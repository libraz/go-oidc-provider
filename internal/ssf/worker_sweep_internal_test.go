package ssf

import (
	"context"
	"errors"
	"strings"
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
	}{
		"out of time with progress":    {partialSweep{deleted: 500}, "level=WARN deleted=500"},
		"out of time without progress": {partialSweep{}, "level=ERROR deleted=0"},
		"a step failed":                {partialSweep{deleted: 500, err: errors.New("disk full")}, "level=ERROR deleted=500"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, _, _, log := newWorkerEnv(t).stallingWorker(t)
			w.events = &tc.queue
			if tc.queue.err != nil {
				w.sweepTimeout = time.Minute
			}
			w.deleteExpired(t.Context(), testNow)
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
