package tokenendpoint

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/grants/authcode"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// failingCodeLookup answers every Find with err.
type failingCodeLookup struct {
	store.AuthorizationCodeStore
	err error
}

func (s failingCodeLookup) Find(context.Context, string) (*store.AuthorizationCode, error) {
	return nil, s.err
}

// TestCodeReplay_ReportsALookupThatHidesTheGrant replays a code whose grant
// only the lookup could name. The answer is the same for a failed lookup as for
// a missing code, so the event and its line are the sign that the tokens stay
// valid.
func TestCodeReplay_ReportsALookupThatHidesTheGrant(t *testing.T) {
	t.Parallel()

	const code, cause = "replayed-code", "dial tcp 10.1.2.3:5432: connection refused"
	for name, tc := range map[string]struct {
		err   error
		lines int
	}{
		"store fault": {errors.New(cause), 1},
		"no code":     {store.ErrNotFound, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var log bytes.Buffer
			refreshes, events := &captureRefreshStore{}, &captureEmitter{}
			deps := Deps{
				Audit:              audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), events),
				Codes:              failingCodeLookup{inmem.New().AuthorizationCodes(), tc.err},
				RefreshTokens:      refreshes,
				RevocationStrategy: store.RevocationStrategyNone,
			}
			w := httptest.NewRecorder()
			writeAuthCodeExchangeError(t.Context(), w, deps, authCodeInputs{Code: code, ClientID: "client-1"}, &authcode.ReplayError{})

			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_grant"`) {
				t.Errorf("answer = %d %s, want 400 invalid_grant", w.Code, w.Body)
			}
			if got := refreshes.revokedGrantID(); got != "" {
				t.Errorf("revoked grant %q, want none", got)
			}
			var failed []audit.Event
			for _, ev := range events.events {
				if ev.Name == auditTokenRevokeFailed {
					failed = append(failed, ev)
				}
			}
			if len(failed) != tc.lines {
				t.Fatalf("%d %s events, want %d", len(failed), auditTokenRevokeFailed, tc.lines)
			}
			wrote := log.String()
			if got := strings.Count(wrote, "\n"); got != tc.lines {
				t.Fatalf("%d log lines, want %d: %s", got, tc.lines, wrote)
			}
			if tc.lines == 0 {
				return
			}
			want := map[string]any{"failure_stage": "code_lookup", "retryable": false, "surface": "code_replay_code_lookup"}
			if ev := failed[0]; ev.ClientID != "client-1" || ev.Level != audit.LevelError || !maps.Equal(ev.Extras, want) {
				t.Errorf("event = %+v, want a warning for client-1 with %v", ev, want)
			}
			for _, want := range []string{"level=ERROR", "not revoked", "client_id=client-1", "failure_stage=code_lookup", cause} {
				if !strings.Contains(wrote, want) {
					t.Errorf("log = %q, want %q in it", wrote, want)
				}
			}
			if strings.Contains(wrote, code) {
				t.Errorf("log = %q names the code", wrote)
			}
		})
	}
}
