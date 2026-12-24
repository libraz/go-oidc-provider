// Package panicsafe is how the OP reports a panic it recovered, and contains
// one on a goroutine it starts itself. The embedder cannot recover there, so an
// unrecovered panic ends the process. A request goroutine does not need [Do]:
// net/http, or the embedder's middleware, recovers that one.
//
// The unit to contain is the smallest one whose failure the caller already
// handles, for example the delivery of one event, so that the rest goes on.
//
// A report gives a fixed reason, the Go type of the panic value and the place.
// It never gives the text of the value, which may quote a secret or a person's
// data in a form no redaction recognises.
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

// ErrPanic is the error a recovered panic is reported as.
var ErrPanic = errors.New("panicked")

// Do calls fn and returns its error. It reports a panic of fn as [Log] does,
// with unit, a fixed name of the work.
func Do(ctx context.Context, logger *slog.Logger, unit string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = Log(ctx, logger, unit, r)
		}
	}()
	return fn()
}

// Log writes one line about the recovered panic r of unit to logger, with
// attrs, and returns the error of [Recovered] under the name of unit. Only the
// deferred function that recovered r may call it. A nil logger writes nothing,
// and one that panics in turn is contained.
func Log(ctx context.Context, logger *slog.Logger, unit string, r any, attrs ...any) error {
	function, source := origin()
	if logger == nil {
		return fmt.Errorf("%s: %w", unit, Recovered(r))
	}
	Logger(logger).ErrorContext(ctx, "recovered a panic", append([]any{
		"unit", unit, "panic_type", fmt.Sprintf("%T", r), "function", function, "source", source,
	}, attrs...)...)
	return &loggedPanic{fmt.Errorf("%s: %w", unit, Recovered(r))}
}

// loggedPanic is the error of a panic that has its line in the log.
type loggedPanic struct{ error }

func (e *loggedPanic) Unwrap() error { return e.error }

// Logged reports whether err itself, not one it wraps, is the error [Do] or
// [Log] returned for a panic they wrote a line about.
func Logged(err error) bool {
	_, ok := err.(*loggedPanic) //nolint:errorlint // the caller walks the chain
	return ok
}

// Unlogged returns err without the mark [Logged] looks for. A failure kept for
// later callers needs it: each of them reports the failure for itself.
func Unlogged(err error) error {
	if logged, ok := err.(*loggedPanic); ok { //nolint:errorlint // only the mark itself comes off
		return logged.error
	}
	return err
}

// Recovered returns an error that wraps [ErrPanic] and names the Go type of the
// recovered panic r and its place, for a caller whose error is logged elsewhere.
// Only the deferred function that recovered r may call it.
func Recovered(r any) error {
	function, source := origin()
	return fmt.Errorf("%w with a value of type %T in %s (%s)", ErrPanic, r, function, source)
}

// origin names the innermost function that panicked, and its file:line. It
// reads the stack of the panic, which stands until the deferred function
// returns: the frame that called into the runtime's panic.
func origin() (function, source string) {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	for panicking, more := false, true; more; {
		var frame runtime.Frame
		frame, more = frames.Next()
		switch {
		case frame.Function == "runtime.gopanic":
			panicking = true
		case panicking && !strings.HasPrefix(frame.Function, "runtime."):
			return frame.Function, fmt.Sprintf("%s:%d", frame.File, frame.Line)
		}
	}
	return "", ""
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
