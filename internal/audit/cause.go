package audit

import (
	"context"
	"log/slog"
	"strings"

	"github.com/libraz/go-oidc-provider/internal/redact"
)

// LogCause returns an [Emitter] that writes the [Event.Cause] of each event
// to logger and passes the event on to next without it. Every failure site
// reports through the emitter it already holds, so none needs a logger of
// its own. A nil logger drops the cause.
//
// The line carries the event's level and message and, when set, its
// client_id, endpoint, failure_stage and reason, which tie it to the audit
// record. An error's text is free-form, so it goes through [redact.Mask].
func LogCause(logger *slog.Logger, next Emitter) Emitter {
	return causeLogger{logger: logger, next: OrDiscard(next)}
}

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
			slog.Default().Warn("audit emitter: operational logger panicked",
				slog.String("event", ev.Name), slog.Any("panic", r))
		}
	}()
	level := ev.Level.slogLevel()
	if !c.logger.Enabled(ctx, level) {
		return
	}
	attrs := []slog.Attr{slog.String("event", ev.Name)}
	attrs = appendIfSet(attrs, "client_id", ev.ClientID)
	for _, key := range []string{"endpoint", "failure_stage", "reason"} {
		if value, ok := ev.Extras[key].(string); ok {
			attrs = appendIfSet(attrs, key, value)
		}
	}
	attrs = append(attrs, slog.String("error", redact.Mask(causeText(ev.Cause))))
	c.logger.LogAttrs(ctx, level, ev.Message, attrs...)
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
