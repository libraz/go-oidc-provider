package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/redact"
)

// TestLogCause_SplitsTheCauseFromTheRecord checks that the error reaches the
// operational log, masked, and no part of it the audit record.
func TestLogCause_SplitsTheCauseFromTheRecord(t *testing.T) {
	t.Parallel()

	var operational, trail bytes.Buffer
	em := audit.LogCause(slog.New(redact.WrapHandler(slog.NewJSONHandler(&operational, nil))),
		audit.Slog(slog.New(slog.NewJSONHandler(&trail, nil))))
	em.Emit(context.Background(), audit.Event{
		Name: "token.revoke_failed", Level: audit.LevelError, Message: "revocation failed", ClientID: "rp-1",
		Extras: map[string]any{"failure_stage": "token_revoke", "retryable": true},
		Cause:  errors.New("dial db-7: refused, refresh_token=rt-secret"),
	})

	var line map[string]any
	if err := json.Unmarshal(operational.Bytes(), &line); err != nil {
		t.Fatalf("operational log: %v: %s", err, operational.String())
	}
	for key, want := range map[string]any{
		"level": "ERROR", "msg": "revocation failed", "event": "token.revoke_failed", "client_id": "rp-1",
		"failure_stage": "token_revoke", "error": "dial db-7: refused, refresh_token=[REDACTED]",
	} {
		if line[key] != want {
			t.Errorf("operational log %s = %v, want %v", key, line[key], want)
		}
	}
	if _, ok := line["audit"]; ok {
		t.Errorf("the operational line is marked as an audit record: %v", line)
	}
	if strings.Contains(trail.String(), "db-7") || !strings.Contains(trail.String(), `"failure_stage":"token_revoke"`) {
		t.Errorf("audit record = %s, want the stage and no error text", trail.String())
	}
}

// TestLogOnly_RaisesNoEvent checks that the line has the members of an event's
// line, that no sink hears of it, and that a logged cause is not repeated.
func TestLogOnly_RaisesNoEvent(t *testing.T) {
	t.Parallel()

	var operational, trail bytes.Buffer
	sink := audit.Slog(slog.New(slog.NewJSONHandler(&trail, nil)))
	em := audit.LogCause(slog.New(slog.NewJSONHandler(&operational, nil)), sink)
	ev := audit.Event{
		Level: audit.LevelError, Message: "refused", ClientID: "rp-1",
		Extras: map[string]any{"endpoint": "token", "failure_stage": "client_keys_fetch"}, Cause: errors.New("key host is down"),
	}
	audit.LogOnly(context.Background(), em, ev)

	var line map[string]any
	if err := json.Unmarshal(operational.Bytes(), &line); err != nil {
		t.Fatalf("operational log: %v: %s", err, operational.String())
	}
	delete(line, "time")
	want := map[string]any{
		"level": "ERROR", "msg": "refused", "client_id": "rp-1",
		"endpoint": "token", "failure_stage": "client_keys_fetch", "error": "key host is down",
	}
	if !maps.Equal(line, want) {
		t.Errorf("operational line = %v, want %v", line, want)
	}

	operational.Reset()
	ev.Cause = audit.Logged(ev.Cause, audit.LevelWarn)
	audit.LogOnly(context.Background(), em, ev)
	ev.Cause = nil
	audit.LogOnly(context.Background(), em, ev)
	audit.LogOnly(context.Background(), sink, ev)
	audit.LogOnly(context.Background(), nil, ev)
	if operational.Len() != 0 || trail.Len() != 0 {
		t.Errorf("log = %q, audit = %q, want nothing", operational.String(), trail.String())
	}
}

func TestLogCause_WritesNothingWithoutACause(t *testing.T) {
	t.Parallel()

	var operational bytes.Buffer
	em := audit.LogCause(slog.New(slog.NewJSONHandler(&operational, nil)), nil)
	em.Emit(context.Background(), audit.Event{Name: "token.issued"})
	if operational.Len() != 0 {
		t.Errorf("operational log = %s, want nothing", operational.String())
	}
	audit.LogCause(nil, nil).Emit(context.Background(), audit.Event{Name: "x", Cause: errors.New("boom")})
}

func TestLogCause_ContainsALoggerPanic(t *testing.T) {
	t.Parallel()

	var trail bytes.Buffer
	em := audit.LogCause(slog.New(panickingHandler{}), audit.Slog(slog.New(slog.NewJSONHandler(&trail, nil))))
	em.Emit(context.Background(), audit.Event{Name: "token.revoke_failed", Cause: errors.New("boom")})
	if trail.Len() == 0 {
		t.Error("the audit record was lost with the operational line")
	}
}

// belowError takes every record but errors, as one half of a split log does.
type belowError struct{ slog.Handler }

func (belowError) Enabled(_ context.Context, level slog.Level) bool { return level < slog.LevelError }

// TestLogCause_NamesAPanicWhoseLineTheLoggerDrops: the panic counts as logged,
// but this logger takes no errors, so the event's line has to name it.
func TestLogCause_NamesAPanicWhoseLineTheLoggerDrops(t *testing.T) {
	t.Parallel()

	var operational bytes.Buffer
	logger := slog.New(belowError{slog.NewTextHandler(&operational, nil)})
	cause := panicsafe.Do(context.Background(), logger, "lookup", func() error { panic("x") })
	audit.LogCause(logger, nil).
		Emit(context.Background(), audit.Event{Name: "client.lookup_failed", Level: audit.LevelWarn, Cause: cause})
	if got := operational.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "client.lookup_failed") {
		t.Errorf("log = %q, want the line of the event alone", got)
	}
}

// refusesOnce panics on the first record and hands the next ones on.
type refusesOnce struct {
	slog.Handler

	refused *bool
}

func (h refusesOnce) Handle(ctx context.Context, r slog.Record) error {
	if !*h.refused {
		*h.refused = true
		return panickingHandler{}.Handle(ctx, r)
	}
	return h.Handler.Handle(ctx, r)
}

// TestLogCause_ReportsAPanicToTheSameLogger: there is no other log to use, and
// a handler that fails on one line may take the next.
func TestLogCause_ReportsAPanicToTheSameLogger(t *testing.T) {
	t.Parallel()

	var operational bytes.Buffer
	em := audit.LogCause(slog.New(refusesOnce{slog.NewTextHandler(&operational, nil), new(bool)}), nil)
	em.Emit(context.Background(), audit.Event{Name: "token.revoke_failed", Cause: errors.New("boom")})
	assertPanicLine(t, operational.String(), "token.revoke_failed")
}

// clientFacing is an error that keeps quiet about what it wraps.
type clientFacing struct{ cause error }

func (clientFacing) Error() string   { return "server_error" }
func (e clientFacing) Unwrap() error { return e.cause }

func TestLogCause_NamesWhatAClientFacingErrorHides(t *testing.T) {
	t.Parallel()

	refused := errors.New("dial db-7: refused")
	for want, cause := range map[string]error{
		"server_error: lookup: dial db-7: refused": clientFacing{fmt.Errorf("lookup: %w", refused)},
		"lookup: dial db-7: refused":               fmt.Errorf("lookup: %w", refused),
		"a\ndial db-7: refused":                    errors.Join(errors.New("a"), refused),
		"server_error":                             clientFacing{},
	} {
		var operational bytes.Buffer
		audit.LogCause(slog.New(slog.NewJSONHandler(&operational, nil)), nil).
			Emit(context.Background(), audit.Event{Name: "x", Cause: cause})
		var line map[string]any
		if err := json.Unmarshal(operational.Bytes(), &line); err != nil {
			t.Fatalf("operational log: %v: %s", err, operational.String())
		}
		if line["error"] != want {
			t.Errorf("error = %q, want %q", line["error"], want)
		}
	}
}

// TestLogCause_WritesALoggedErrorOnce passes on an error an earlier event
// named, and counts the lines of the later one.
func TestLogCause_WritesALoggedErrorOnce(t *testing.T) {
	t.Parallel()

	refused, other := errors.New("dial db-7: refused"), errors.New("disk full")
	logged := audit.Logged(refused, audit.LevelWarn)
	panicked := func(l *slog.Logger) error {
		return fmt.Errorf("client rp-1: %w", panicsafe.Do(context.Background(), l, "lookup", func() error { panic("x") }))
	}
	for name, tc := range map[string]struct {
		cause error
		level slog.Level
		lines int
	}{
		"a panic with its line":           {panicked(slog.New(slog.DiscardHandler)), slog.LevelInfo, 0},
		"a panic without a line":          {panicked(nil), slog.LevelInfo, 1},
		"a panic beside another failure":  {errors.Join(panicked(slog.New(slog.DiscardHandler)), other), slog.LevelInfo, 1},
		"logged":                          {logged, slog.LevelInfo, 0},
		"logged and wrapped":              {clientFacing{fmt.Errorf("lookup: %w", logged)}, slog.LevelInfo, 0},
		"both logged":                     {errors.Join(logged, audit.Logged(other, audit.LevelError)), slog.LevelInfo, 0},
		"one of two logged":               {errors.Join(logged, other), slog.LevelInfo, 1},
		"logged, with its class":          {fmt.Errorf("%w: %w", other, logged), slog.LevelInfo, 0},
		"not logged, with its class":      {fmt.Errorf("%w: %w", other, refused), slog.LevelInfo, 1},
		"not logged":                      {refused, slog.LevelInfo, 1},
		"the logger dropped that warning": {logged, slog.LevelError, 1},
	} {
		var operational bytes.Buffer
		handler := slog.NewJSONHandler(&operational, &slog.HandlerOptions{Level: tc.level})
		audit.LogCause(slog.New(handler), nil).
			Emit(context.Background(), audit.Event{Name: "x", Level: audit.LevelError, Cause: tc.cause})
		if got := bytes.Count(operational.Bytes(), []byte("\n")); got != tc.lines {
			t.Errorf("%s: %d lines, want %d: %s", name, got, tc.lines, operational.String())
		}
	}
	if audit.Logged(nil, audit.LevelError) != nil || !errors.Is(logged, refused) || logged.Error() != refused.Error() {
		t.Error("Logged changes what the error is")
	}
}
