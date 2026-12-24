package audit

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"

	"github.com/libraz/go-oidc-provider/internal/panicsafe"
	"github.com/libraz/go-oidc-provider/internal/timex"
)

// LogCause returns an [Emitter] that writes the [Event.Cause] of each event
// to logger and passes the event on to next without it. Every failure site
// reports through the emitter it already holds, so none needs a logger of
// its own. A nil logger drops the cause.
//
// The line carries the event's level and message and, when set, its
// client_id, endpoint, failure_stage and reason, which tie it to the audit
// record. A cause that [Logged] marks gets no second line, nor does a panic
// [panicsafe.Log] wrote about. Masking the
// secrets in the text is the logger's, see [redact.WrapHandler].
func LogCause(logger *slog.Logger, next Emitter) Emitter {
	return causeLogger{logger: logger, next: OrDiscard(next)}
}

// LogOnly writes the Cause of ev to the logger behind e as [LogCause] does and
// raises no event, whether or not ctx has ended. It is for a failure that no
// event of its own reports. An emitter that neither [LogCause] nor [Hold]
// returned drops it.
func LogOnly(ctx context.Context, e Emitter, ev Event) {
	if h, ok := e.(*heldEmitter); ok {
		h.add(func() { LogOnly(ctx, h.next, ev) })
		return
	}
	if c, ok := e.(causeLogger); ok && ev.Cause != nil && c.logger != nil {
		ctx, end := timex.DetachRecord(ctx)
		defer end()
		c.log(ctx, ev)
	}
}

// Logged marks err as the Cause of an event raised at level. A failure that
// raises a second event passes it on marked, so the log names one error once:
// with the first event, the specific one. It returns nil for a nil err.
func Logged(err error, level Level) error {
	if err == nil {
		return nil
	}
	return &loggedError{error: err, level: level}
}

type loggedError struct {
	error

	level Level
}

func (e *loggedError) Unwrap() error { return e.error }

type causeLogger struct {
	logger *slog.Logger
	next   Emitter
}

// Emit implements [Emitter].
func (c causeLogger) Emit(ctx context.Context, ev Event) {
	if ev.Cause != nil && c.logger != nil {
		c.log(ctx, ev)
	}
	ev.Cause = nil
	c.next.Emit(ctx, ev)
}

func (c causeLogger) log(ctx context.Context, ev Event) {
	defer func() {
		if r := recover(); r != nil {
			// The handler may take this line where it failed on the other.
			_ = panicsafe.Log(ctx, c.logger, "cause of an event", r, "event", ev.Name)
		}
	}()
	level := ev.Level.slogLevel()
	if !c.logger.Enabled(ctx, level) || c.written(ctx, ev.Cause) {
		return
	}
	attrs := appendIfSet(nil, "event", ev.Name)
	attrs = appendIfSet(attrs, "client_id", ev.ClientID)
	for _, key := range []string{"endpoint", "failure_stage", "reason"} {
		if value, ok := ev.Extras[key].(string); ok {
			attrs = appendIfSet(attrs, key, value)
		}
	}
	attrs = append(attrs, slog.String("error", causeText(ev.Cause)))
	c.logger.LogAttrs(ctx, level, ev.Message, attrs...)
}

// written reports whether an earlier line names err. One the logger dropped
// for its level does not count, nor does one that names a part of err only.
func (c causeLogger) written(ctx context.Context, err error) bool {
	if panicsafe.Logged(err) {
		return c.logger.Enabled(ctx, slog.LevelError)
	}
	switch e := err.(type) { //nolint:errorlint // walks the chain itself
	case *loggedError:
		return c.logger.Enabled(ctx, e.level.slogLevel())
	case interface{ Unwrap() error }:
		return c.written(ctx, e.Unwrap())
	case interface{ Unwrap() []error }:
		inner := e.Unwrap()
		joined := errors.Join(inner...)
		if joined == nil {
			return false
		}
		if joined.Error() != err.Error() {
			// Several %w in one text name one failure, its class beside its cause.
			return slices.ContainsFunc(inner, func(err error) bool { return c.written(ctx, err) })
		}
		return !slices.ContainsFunc(inner, func(err error) bool { return !c.written(ctx, err) })
	default:
		return false
	}
}

// causeText is the text of err with that of every error it wraps and does not
// quote itself: an error meant for the client keeps quiet about its cause.
func causeText(err error) string {
	text := err.Error()
	var wrapped []error
	switch err := err.(type) { //nolint:errorlint // walks the chain itself
	case interface{ Unwrap() error }:
		wrapped = []error{err.Unwrap()}
	case interface{ Unwrap() []error }:
		wrapped = err.Unwrap()
	}
	for _, inner := range wrapped {
		if inner == nil {
			continue
		}
		if quoted := causeText(inner); !strings.Contains(text, quoted) {
			text += ": " + quoted
		}
	}
	return text
}
