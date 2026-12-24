package endpointsupport_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/endpointsupport"
	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/remotecache"
)

type faultEmitter struct{ events []audit.Event }

func (e *faultEmitter) Emit(_ context.Context, ev audit.Event) { e.events = append(e.events, ev) }

// TestReportServerError_AbandonedRequest pins which cancellations are a
// failure: only the caller's own is not.
func TestReportServerError_AbandonedRequest(t *testing.T) {
	t.Parallel()

	live := t.Context()
	gone, cancel := context.WithCancel(live)
	cancel()
	late, stop := context.WithTimeout(live, 0)
	t.Cleanup(stop)
	canceled := fmt.Errorf("store: %w", context.Canceled)
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want int
	}{
		{"the caller left", gone, canceled, 0},
		{"the store cancelled itself", live, canceled, 1},
		{"the request ran out of time and the store says cancelled", late, canceled, 1},
		{"the request ran out of time", late, context.DeadlineExceeded, 1},
		{"the store timed out as the caller left", gone, context.DeadlineExceeded, 1},
		{"the store timed out", live, context.DeadlineExceeded, 1},
		{"the store failed as the caller left", gone, errors.New("disk full"), 1},
		{"no cause", live, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := &faultEmitter{}
			endpointsupport.ReportServerError(tc.ctx, rec, endpointsupport.ServerFault{
				Endpoint: auditevent.EndpointToken, Stage: auditevent.StageConfiguration, Err: tc.err,
			})
			if len(rec.events) != tc.want {
				t.Fatalf("%d events, want %d", len(rec.events), tc.want)
			}
		})
	}
}

// TestLogFetchFailure_LevelNamesTheSide: a foreign host's outage is a warning,
// a fetch the OP itself could not make is an error.
func TestLogFetchFailure_LevelNamesTheSide(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, level string
		err         error
	}{
		{"the host is down", "WARN", errors.New("connection refused")},
		{"no slot was free", "ERROR", fmt.Errorf("fetch: %w", remotecache.ErrOverloaded)},
		{"the transport panicked", "ERROR", fmt.Errorf("fetch: %w", panicsafe.ErrPanic)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var log strings.Builder
			emitter := audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), nil)
			endpointsupport.LogFetchFailure(t.Context(), emitter, "a document could not be fetched", endpointsupport.ServerFault{
				Endpoint: auditevent.EndpointToken, Stage: auditevent.StageConfiguration, Err: tc.err,
			})
			if strings.Count(log.String(), "\n") != 1 || !strings.Contains(log.String(), "level="+tc.level+" ") {
				t.Errorf("log = %q, want one line at %s", log.String(), tc.level)
			}
		})
	}
}
