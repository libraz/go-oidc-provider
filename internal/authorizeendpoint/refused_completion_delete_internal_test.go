package authorizeendpoint

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// failingInteractionDelete answers every conditional delete with err.
type failingInteractionDelete struct {
	store.InteractionStoreCAS
	err error
}

func (s failingInteractionDelete) DeleteIfUnchanged(context.Context, *store.Interaction) error {
	return s.err
}

// TestRefusedCompletion_LogsAFailedDelete refuses a completion for good. The
// client gets the refusal whether or not the interaction could be deleted; a
// record that is gone or has moved on is no failure.
func TestRefusedCompletion_LogsAFailedDelete(t *testing.T) {
	t.Parallel()

	const cause = "dial tcp 10.1.2.3:5432: connection refused"
	for name, tc := range map[string]struct {
		err   error
		lines int
	}{
		"deleted":     {nil, 0},
		"gone":        {store.ErrNotFound, 0},
		"moved on":    {store.ErrConflict, 0},
		"store fault": {errors.New(cause), 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			interactions, ok := inmem.New().Interactions().(store.InteractionStoreCAS)
			if !ok {
				t.Fatal("the in-memory interactions have no conditional delete")
			}
			var log bytes.Buffer
			deps := resolved{Deps: Deps{
				Audit:        audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), audit.Discard()),
				Interactions: failingInteractionDelete{interactions, tc.err},
				Issuer:       "https://op.example.com",
			}}
			req := &authorize.Request{ClientID: "client-1", ResponseType: "code", RedirectURI: "https://rp.example.com/cb", State: "state-1"}
			w := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://op.example.com/interaction/i-1", http.NoBody)
			failDurableCompletion(w, r, deps, &store.Interaction{ID: "i-1", ClientID: "client-1"}, req, errRequestURISpent)

			if location := w.Header().Get("Location"); !strings.Contains(location, "error=access_denied") {
				t.Errorf("answer = %d %q, want access_denied sent to the client", w.Code, location)
			}
			wrote := log.String()
			if got := strings.Count(wrote, "\n"); got != tc.lines {
				t.Fatalf("%d log lines, want %d: %s", got, tc.lines, wrote)
			}
			if tc.lines == 0 {
				return
			}
			for _, want := range []string{"level=ERROR", "client_id=client-1", "failure_stage=interaction_save", cause} {
				if !strings.Contains(wrote, want) {
					t.Errorf("log = %q, want %q in it", wrote, want)
				}
			}
		})
	}
}
