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
// and the log is the only sign of it.
func TestAttempt_CancelLogsAStoreFault(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err          error
		lines, count int
	}{
		"store fault":    {errors.New("connection refused"), 1, 1},
		"record is gone": {store.ErrNotFound, 0, 1},
		"returned":       {nil, 0, 0},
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
			attempt.Cancel(context.Background())
			attempt.Cancel(context.Background())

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
			for _, want := range []string{"level=WARN", "subject=alice", "connection refused"} {
				if tc.lines > 0 && !strings.Contains(out, want) {
					t.Errorf("log = %q, want %q in it", out, want)
				}
			}
		})
	}
}
