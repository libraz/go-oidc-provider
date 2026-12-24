package authorizeendpoint

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// leavingDriver fails every render, after ending the request when it can.
type leavingDriver struct {
	interaction.JSONDriver
	leave context.CancelFunc
}

func (d leavingDriver) Render(http.ResponseWriter, *http.Request, interaction.Prompt) error {
	if d.leave != nil {
		d.leave()
	}
	return context.Canceled
}

type countingEmitter map[string]int

func (c countingEmitter) Emit(_ context.Context, ev audit.Event) { c[ev.Name]++ }

// TestRenderPrompt_CallerLeftIsNoRenderFailure renders a prompt for a browser
// that goes away. Nothing failed, so there is no event and no line.
func TestRenderPrompt_CallerLeftIsNoRenderFailure(t *testing.T) {
	t.Parallel()

	for name, left := range map[string]bool{"caller left": true, "caller stays": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			driver := leavingDriver{}
			events := 1
			if left {
				driver.leave, events = cancel, 0
			}
			var log bytes.Buffer
			raised := countingEmitter{}
			deps := resolved{Deps: Deps{Driver: driver, Audit: audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), raised)}}
			w := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://op.example.com/interaction/i-1", http.NoBody)
			renderPrompt(w, r, deps, "client-1", interaction.Prompt{Type: "auth.password"})

			if raised[opAuditInteractionRenderFailed] != events || raised["endpoint.server_error"] != events {
				t.Errorf("events = %v, want %d of each", raised, events)
			}
			if got := strings.Count(log.String(), "\n"); got != events {
				t.Errorf("%d log lines, want %d: %s", got, events, log.String())
			}
			if w.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", w.Code)
			}
		})
	}
}
