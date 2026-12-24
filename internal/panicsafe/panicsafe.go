// Package panicsafe contains a panic on a goroutine the OP starts itself. The
// embedder cannot recover there, so an unrecovered one ends the process. A
// request goroutine does not need it: net/http, or the embedder's middleware,
// recovers that one.
//
// The unit to contain is the smallest one whose failure the caller already
// handles, for example the delivery of one event, so that the rest goes on.
package panicsafe

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strings"

	internallog "github.com/libraz/go-oidc-provider/internal/log"
)

// ErrPanic is the error [Do] returns for a panic.
var ErrPanic = errors.New("panicked")

// Do calls fn and returns its error. A panic of fn becomes an error that wraps
// [ErrPanic], and one line on logger with unit, a fixed name of the work, and
// the function, file and line that panicked. The error and the line give the Go
// type of the panic value and never its text, which may quote a secret. A nil
// logger writes nothing, and one that panics in turn is contained too.
func Do(ctx context.Context, logger *slog.Logger, unit string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			kind := fmt.Sprintf("%T", r)
			err = fmt.Errorf("%s: %w with a value of type %s", unit, ErrPanic, kind)
			function, source := origin()
			Logger(logger).ErrorContext(ctx, "background work panicked",
				"unit", unit, "panic_type", kind, "function", function, "source", source)
		}
	}()
	return fn()
}

// origin names the innermost function that panicked, and its file:line. The
// deferred function of [Do] calls it, while the stack of the panic still stands.
func origin() (function, source string) {
	const self = "github.com/libraz/go-oidc-provider/internal/panicsafe."
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	for {
		frame, more := frames.Next()
		if !strings.HasPrefix(frame.Function, "runtime.") && !strings.HasPrefix(frame.Function, self) {
			return frame.Function, fmt.Sprintf("%s:%d", frame.File, frame.Line)
		}
		if !more {
			return "", ""
		}
	}
}

// Logger returns a logger that writes to l and drops a line on which the
// handler of l panics. A nil l writes nothing.
func Logger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.New(internallog.DiscardHandler{})
	}
	if _, ok := l.Handler().(handler); ok {
		return l
	}
	return slog.New(handler{next: l.Handler()})
}

// handler passes every call on to next and recovers its panics.
type handler struct{ next slog.Handler }

// Enabled implements [slog.Handler].
func (h handler) Enabled(ctx context.Context, level slog.Level) (enabled bool) {
	defer func() { _ = recover() }()
	return h.next.Enabled(ctx, level)
}

// Handle implements [slog.Handler].
func (h handler) Handle(ctx context.Context, record slog.Record) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrPanic
		}
	}()
	return h.next.Handle(ctx, record)
}

// WithAttrs implements [slog.Handler].
func (h handler) WithAttrs(attrs []slog.Attr) (out slog.Handler) {
	defer func() {
		if recover() != nil {
			out = h
		}
	}()
	return handler{next: h.next.WithAttrs(attrs)}
}

// WithGroup implements [slog.Handler].
func (h handler) WithGroup(name string) (out slog.Handler) {
	defer func() {
		if recover() != nil {
			out = h
		}
	}()
	return handler{next: h.next.WithGroup(name)}
}
