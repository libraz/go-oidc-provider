package audit_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/timex"
)

type emitFunc func(context.Context, audit.Event)

func (f emitFunc) Emit(ctx context.Context, ev audit.Event) { f(ctx, ev) }

// TestEmitDetached_OutlivesTheRequest raises an event for a request that has
// ended: the emitter gets a live context with a limit, a shutdown waits for it,
// and the context ends with the call.
func TestEmitDetached_OutlivesTheRequest(t *testing.T) {
	t.Parallel()

	var tracker timex.Detached
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	var given context.Context
	audit.EmitDetached(tracker.Track(ended), emitFunc(func(ctx context.Context, _ audit.Event) {
		given = ctx
		if ctx.Err() != nil {
			t.Errorf("the emitter got an ended context: %v", ctx.Err())
		}
		if _, limited := ctx.Deadline(); !limited {
			t.Error("the emitter got a context without a limit")
		}
		if tracker.Wait(ended) == nil {
			t.Error("a shutdown would not wait for the emitter")
		}
	}), audit.Event{Name: "token.issued"})
	if given == nil {
		t.Fatal("no event was raised")
	}
	if given.Err() == nil {
		t.Error("the context outlives the call")
	}
	if err := tracker.Wait(t.Context()); err != nil {
		t.Errorf("Wait after the call = %v", err)
	}
	audit.EmitDetached(t.Context(), nil, audit.Event{Name: "token.issued"})
}

// TestEmitDetached_OutlivesAnExpiredSection raises the event that reports a
// section ran out of time from inside that section.
func TestEmitDetached_OutlivesAnExpiredSection(t *testing.T) {
	t.Parallel()

	section, end := timex.Detach(t.Context(), 0)
	defer end()
	<-section.Done()
	raised := false
	audit.EmitDetached(section, emitFunc(func(ctx context.Context, _ audit.Event) {
		raised = true
		if err := ctx.Err(); err != nil {
			t.Errorf("the emitter got an ended context: %v", err)
		}
	}), audit.Event{Name: "logout.back_channel.failed"})
	if !raised {
		t.Error("no event was raised")
	}
}

type contextLog struct {
	slog.Handler
	err *error
}

func (l contextLog) Handle(ctx context.Context, _ slog.Record) error {
	*l.err = ctx.Err()
	return nil
}

// TestLogOnly_OutlivesTheRequest logs a cause for a request that has ended: the
// log handler gets a live context.
func TestLogOnly_OutlivesTheRequest(t *testing.T) {
	t.Parallel()

	ended, cancel := context.WithCancel(t.Context())
	cancel()
	given := errors.New("no line was written")
	em := audit.LogCause(slog.New(contextLog{slog.NewTextHandler(io.Discard, nil), &given}), nil)
	audit.LogOnly(ended, em, audit.Event{Level: audit.LevelError, Message: "refused", Cause: errors.New("store down")})
	if given != nil {
		t.Errorf("the log handler: %v, want a live context", given)
	}
}
