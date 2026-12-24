package registrationendpoint

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// operatorLog collects the lines of the operational logger and the names of
// the audit events beside them.
type operatorLog struct {
	bytes.Buffer
	events eventNames
}

func (l *operatorLog) emitter() audit.Emitter {
	return audit.LogCause(slog.New(slog.NewJSONHandler(&l.Buffer, nil)), &l.events)
}

func (l *operatorLog) lines(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(l.String()) {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		out = append(out, fields)
	}
	return out
}

// requireLine fails unless line has every wanted field and an error.
func requireLine(t *testing.T, line, want map[string]any) {
	t.Helper()
	for key, value := range want {
		if line[key] != value {
			t.Errorf("%s = %v, want %v in %v", key, line[key], value, line)
		}
	}
	if text, _ := line["error"].(string); text == "" {
		t.Errorf("no error in %v", line)
	}
}

type fixedInitialToken struct {
	store.InitialAccessTokenStore
	rec          *store.InitialAccessToken
	incrementErr error
}

func (s fixedInitialToken) GetByHash(_ context.Context, hash string) (*store.InitialAccessToken, error) {
	if s.rec == nil {
		return nil, store.ErrNotFound
	}
	rec := *s.rec
	rec.HashedValue = hash
	return &rec, nil
}

func (s fixedInitialToken) IncrementUses(context.Context, string) (int, error) {
	return 0, s.incrementErr
}

func bearerRequest(method, target, body string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, hangupIssuer+target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer presented-secret")
	return r
}

// TestRefusedToken_WritesOneLine: a refused token is one event and one line at
// the event's level, and neither holds the token.
func TestRefusedToken_WritesOneLine(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 3, 0, 0, 0, 0, time.UTC)
	live := store.InitialAccessToken{ID: "iat", Tag: "tenant-a", ExpiresAt: now.AddDate(100, 0, 0)}
	expired, used := live, live
	expired.ExpiresAt = now.AddDate(-1, 0, 0)
	used.Uses = 1
	for name, tc := range map[string]struct {
		tokens              fixedInitialToken
		method, target      string
		event, level, quote string
	}{
		"unknown initial token":  {fixedInitialToken{}, http.MethodPost, "/register", auditDCRIATInvalid, "INFO", ""},
		"expired initial token":  {fixedInitialToken{rec: &expired}, http.MethodPost, "/register", auditDCRIATExpired, "INFO", "tenant-a"},
		"used initial token":     {fixedInitialToken{rec: &used}, http.MethodPost, "/register", auditDCRIATConsumed, "WARN", "tenant-a"},
		"concurrent use":         {fixedInitialToken{rec: &live, incrementErr: store.ErrConflict}, http.MethodPost, "/register", auditDCRIATConsumed, "INFO", "tenant-a"},
		"wrong management token": {fixedInitialToken{}, http.MethodGet, "/register/" + hangupClientID, auditDCRRATInvalid, "WARN", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, st := newHangupStore(t)
			var log operatorLog
			w := httptest.NewRecorder()
			Handler(Deps{
				Issuer: hangupIssuer, RegisterPath: "/register", Clients: st, Audit: log.emitter(),
				RegistrationAccessTokens: st.RegistrationAccessTokens(), InitialAccessTokens: tc.tokens,
			}).ServeHTTP(w, bearerRequest(tc.method, tc.target,
				`{"redirect_uris":["https://rp.example.com/cb"],"token_endpoint_auth_method":"none"}`))

			if w.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401: %s", w.Code, w.Body)
			}
			lines := log.lines(t)
			if len(lines) != 1 || !slices.Equal(log.events, eventNames{tc.event}) {
				t.Fatalf("lines = %v, events = %v; want one of each", lines, log.events)
			}
			requireLine(t, lines[0], map[string]any{"event": tc.event, "level": tc.level})
			if text := log.String(); !strings.Contains(text, tc.quote) || strings.Contains(text, "presented-secret") {
				t.Errorf("line = %s, want %q and not the token", text, tc.quote)
			}
		})
	}
}

// TestRefusedManagementToken_NamesTheReason: the four causes share one answer,
// so the audit event is where an operator tells them apart.
func TestRefusedManagementToken_NamesTheReason(t *testing.T) {
	t.Parallel()

	for reason, prepare := range map[string]func(ctx context.Context, st *inmem.Store) error{
		"client_not_found": func(ctx context.Context, st *inmem.Store) error { return st.DeleteClient(ctx, hangupClientID) },
		"non_dynamic_client": func(ctx context.Context, st *inmem.Store) error {
			client, err := st.GetClient(ctx, hangupClientID)
			if err != nil {
				return err
			}
			client.Source = store.ClientSourceStatic
			return st.UpdateClient(ctx, client)
		},
		"rat_missing": func(ctx context.Context, st *inmem.Store) error {
			return st.RegistrationAccessTokens().Delete(ctx, hangupClientID)
		},
		"hash_mismatch": func(context.Context, *inmem.Store) error { return nil },
	} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			_, st := newHangupStore(t)
			if err := prepare(t.Context(), st); err != nil {
				t.Fatal(err)
			}
			var rec auditRecorder
			w := httptest.NewRecorder()
			Handler(Deps{
				Issuer: hangupIssuer, RegisterPath: "/register", Clients: st, Audit: &rec,
				RegistrationAccessTokens: st.RegistrationAccessTokens(),
			}).ServeHTTP(w, bearerRequest(http.MethodGet, "/register/"+hangupClientID, ""))

			if w.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401: %s", w.Code, w.Body)
			}
			if len(rec.events) != 1 || rec.events[0].Name != auditDCRRATInvalid || rec.events[0].Extras["reason"] != reason {
				t.Errorf("events = %+v, want one %s with reason %q", rec.events, auditDCRRATInvalid, reason)
			}
		})
	}
}
