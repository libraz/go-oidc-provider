package scenarios_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// failingGenerator fails once armed.
type failingGenerator struct{ armed *atomic.Bool }

func (g failingGenerator) Generate(_ context.Context, in op.SubjectGeneratorInput) (op.Subject, error) {
	if g.armed.Load() {
		return "", errors.New(storeFaultText)
	}
	return op.Subject(in.InternalUserID), nil
}

// chooserFaultStore cannot list the sessions of a chooser group once armed.
type chooserFaultStore struct {
	*inmem.Store
	armed *atomic.Bool
}

func (s chooserFaultStore) Sessions() store.SessionStore {
	return chooserFaultSessions{s.Store.Sessions(), s.armed}
}

type chooserFaultSessions struct {
	store.SessionStore
	armed *atomic.Bool
}

func (s chooserFaultSessions) ListByChooserGroup(ctx context.Context, groupID string) ([]*store.Session, error) {
	if s.armed.Load() {
		return nil, errors.New(storeFaultText)
	}
	return s.SessionStore.ListByChooserGroup(ctx, groupID)
}

// TestEndSession_FaultBehindAHintIsLogged fails what a logout compares its
// id_token_hint with. The user is asked to confirm, as for any hint that proves
// nothing, and one log line names the failure.
func TestEndSession_FaultBehindAHintIsLogged(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		stage   string
		options func(backing *inmem.Store, armed *atomic.Bool) []op.Option
	}{
		"subject generator": {"subject_project", func(backing *inmem.Store, armed *atomic.Bool) []op.Option {
			return []op.Option{op.WithStore(backing), op.WithSubjectGenerator(failingGenerator{armed})}
		}},
		"sessions of the chooser group": {"session_lookup", func(backing *inmem.Store, armed *atomic.Bool) []op.Option {
			return []op.Option{op.WithStore(chooserFaultStore{backing, armed})}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			armed, backing := &atomic.Bool{}, inmem.New()
			events, operational := scenariokit.NewAuditCapture(), &lockedBuffer{}
			tk := testkit.NewProvider(t, testkit.WithOptions(append([]op.Option{
				op.WithUserStore(backing.Users()), op.WithAuditLogger(events.Logger()),
				op.WithLogger(slog.New(slog.NewTextHandler(operational, nil))),
			}, tc.options(backing, armed)...)...))
			tk.Store = backing
			backing.PutUser(t.Context(), &store.User{Subject: bclSubject})
			browser := newBCLBrowser(t, tk)
			registerBCLClient(t, tk, "rp", "https://rp.testkit.invalid/callback", "")
			hint := establishBCLGrant(t, tk, browser, "rp", "https://rp.testkit.invalid/callback")
			armed.Store(true)

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
				tk.Server.URL+"/oidc/end_session?"+url.Values{"id_token_hint": {hint}}.Encode(), http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := browser.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<form") {
				t.Fatalf("status = %d, want the confirmation page: %.300s", resp.StatusCode, body)
			}
			log := operational.String()
			if n := linesWith(log, storeFaultText); n != 1 {
				t.Fatalf("%d log lines name the fault, want 1: %s", n, log)
			}
			for line := range strings.Lines(log) {
				if !strings.Contains(line, storeFaultText) {
					continue
				}
				for _, attr := range []string{"level=ERROR", "client_id=rp", "endpoint=end_session", "failure_stage=" + tc.stage} {
					if !strings.Contains(line, attr) {
						t.Errorf("the line lacks %s: %s", attr, line)
					}
				}
			}
			requireNoFaultText(t, events)
		})
	}
}
