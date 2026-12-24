package lockout_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// failingLockouts fails every call with err once it is set.
type failingLockouts struct {
	store.AuthnLockoutStore
	err error
}

func (s *failingLockouts) Get(ctx context.Context, subject string) (*store.AuthnLockoutRecord, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.AuthnLockoutStore.Get(ctx, subject)
}

// TestAttempt_CancelLogsAStoreFault cancels an attempt that reached no
// verdict. When the count cannot be written back the attempt stays counted,
// and the log is the only sign of it, also when the caller has left.
func TestAttempt_CancelLogsAStoreFault(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err          error
		left         bool // the caller gave up on the request
		lines, count int
	}{
		"store fault":              {err: errors.New("connection refused"), lines: 1, count: 1},
		"store fault, caller left": {err: errors.New("connection refused"), left: true, lines: 1, count: 1},
		"record is gone":           {err: store.ErrNotFound, count: 1},
		"returned":                 {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			clock := &fakeClock{t: time.Date(2026, 4, 27, 12, 0, 0, 0, time.UTC)}
			locks := &failingLockouts{AuthnLockoutStore: inmem.New().AuthnLockouts()}
			counter, err := lockout.New(locks, clock)
			if err != nil {
				t.Fatalf("lockout.New: %v", err)
			}
			var log bytes.Buffer
			attempt := mustReserve(t, counter.WithLogger(slog.New(slog.NewTextHandler(&log, nil))))
			locks.err = tc.err
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.left {
				cancel()
			}
			attempt.Cancel(ctx)
			attempt.Cancel(ctx)

			rec, err := locks.AuthnLockoutStore.Get(context.Background(), "alice")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if rec.FailedCount != tc.count {
				t.Errorf("count = %d, want %d", rec.FailedCount, tc.count)
			}
			out := log.String()
			if got := strings.Count(out, "\n"); got != tc.lines {
				t.Errorf("%d log lines, want %d: %s", got, tc.lines, out)
			}
			for _, want := range []string{"level=ERROR", "subject=alice", "connection refused"} {
				if tc.lines > 0 && !strings.Contains(out, want) {
					t.Errorf("log = %q, want %q in it", out, want)
				}
			}
		})
	}
}
