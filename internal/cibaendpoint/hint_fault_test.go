package cibaendpoint_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/ciba"
	"github.com/libraz/go-oidc-provider/internal/cibaendpoint"
)

// leavingResolver fails a hint, and with leave set the caller gives up first.
type leavingResolver struct {
	err   error
	leave func()
}

func (r leavingResolver) Resolve(context.Context, ciba.HintKind, string) (string, error) {
	if r.leave != nil {
		r.leave()
	}
	return "", r.err
}

// TestServe_HintResolutionFaultIsLogged fails the hint resolver. Any error but
// ErrUnknownUser answers login_required, so the line behind the event is what
// tells a directory that is down from a user who cannot be named.
func TestServe_HintResolutionFaultIsLogged(t *testing.T) {
	t.Parallel()

	clock := fixedClock{now: time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)}
	for name, tc := range map[string]struct {
		err          error
		left         bool
		wire, reason string
		lines        int
	}{
		"directory fault": {err: errors.New("directory unavailable"), wire: wireLoginRequired, reason: "hint_resolution_failed", lines: 1},
		"unknown user":    {err: cibaendpoint.ErrUnknownUser, wire: "unknown_user_id", reason: "unknown_user_id"},
		"caller left":     {err: context.Canceled, left: true, wire: wireLoginRequired, reason: "hint_resolution_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			resolver := leavingResolver{err: tc.err}
			if tc.left {
				resolver.leave = cancel
			}
			var log bytes.Buffer
			events := &captureEmitter{}
			deps := newDeps(newTestStore(t, clock), clock)
			deps.HintResolver = resolver
			deps.Audit = audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), events)
			rec := httptest.NewRecorder()
			cibaendpoint.Handler(deps).ServeHTTP(rec, newRequest(nil).WithContext(ctx))

			if got := decodeError(t, rec.Body.Bytes()); rec.Code != http.StatusBadRequest || got != tc.wire {
				t.Fatalf("answer = %d %q, want 400 %q", rec.Code, got, tc.wire)
			}
			if len(events.events) != 1 || events.events[0].Extras["reason"] != tc.reason {
				t.Fatalf("events = %+v, want one with reason %s", events.events, tc.reason)
			}
			out := log.String()
			if got := strings.Count(out, "\n"); got != tc.lines {
				t.Fatalf("%d log lines, want %d: %s", got, tc.lines, out)
			}
			if tc.lines == 1 && (!strings.Contains(out, tc.err.Error()) || !strings.Contains(out, "reason="+tc.reason)) {
				t.Errorf("log = %q, want the cause and the reason", out)
			}
		})
	}
}
