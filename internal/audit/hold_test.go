package audit_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
)

// liveOnly drops a record whose context has ended, as a handler with a
// database behind it does.
type liveOnly struct{ slog.Handler }

func (h liveOnly) Handle(ctx context.Context, r slog.Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return h.Handler.Handle(ctx, r)
}

// TestHold_PassesOnInOrder holds two events and a line without an event, for a
// caller that leaves before they are passed on.
func TestHold_PassesOnInOrder(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	logger := slog.New(liveOnly{slog.NewTextHandler(&out, nil)})
	held, release := audit.Hold(audit.LogCause(logger, audit.Slog(logger)))
	ctx, leave := context.WithCancel(t.Context())
	held.Emit(ctx, audit.Event{Name: "first", Message: "one"})
	audit.LogOnly(ctx, held, audit.Event{Message: "two", Cause: errors.New("boom")})
	held.Emit(ctx, audit.Event{Name: "third", Message: "three"})
	if out.Len() != 0 {
		t.Fatalf("written while held: %s", out.String())
	}
	leave()
	release()
	release()
	at := -1
	for _, message := range []string{"msg=one", "msg=two", "msg=three"} {
		next := strings.Index(out.String(), message)
		if next <= at || strings.Count(out.String(), message) != 1 {
			t.Errorf("%s is missing, repeated or out of order in\n%s", message, out.String())
		}
		at = next
	}
}
