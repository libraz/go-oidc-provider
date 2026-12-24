package authorizeendpoint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/authorize"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// refusedCommitStore counts its transactions and commits none of them.
type refusedCommitStore struct {
	store.Transactional
	begun *int
}

func (s refusedCommitStore) BeginTx(ctx context.Context) (store.Tx, error) {
	tx, err := s.Transactional.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	*s.begun++
	return refusedCommitTx{tx}, nil
}

type refusedCommitTx struct{ store.Tx }

func (refusedCommitTx) Commit() error { return errors.New("commit: broken pipe") }

// failingCodeProbe answers every Find outside a transaction with err.
type failingCodeProbe struct {
	store.AuthorizationCodeStore
	err error
}

func (s failingCodeProbe) Find(context.Context, string) (*store.AuthorizationCode, error) {
	return nil, s.err
}

// TestSilentCommit_NamesTheFailedProbe fails a commit and then the read that
// tells whether it took effect. The one log line names both; the answer and
// the number of attempts follow from the commit alone.
func TestSilentCommit_NamesTheFailedProbe(t *testing.T) {
	t.Parallel()

	const cause = "dial tcp 10.1.2.3:5432: connection refused"
	for name, tc := range map[string]struct {
		err   error
		named bool
	}{
		"store fault":         {errors.New(cause), true},
		"conflict of a read":  {fmt.Errorf("%s: %w", cause, store.ErrConflict), true},
		"nothing was written": {store.ErrNotFound, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
			clock := fixedAuthorizeClock(now)
			backing := inmem.New(inmem.WithClock(clock))
			grant := &store.Grant{ID: "grant-1", Subject: "user-1", ClientID: "client-1", Scope: []string{"openid"}, CreatedAt: now, UpdatedAt: now}
			if err := backing.Grants().Save(t.Context(), grant); err != nil {
				t.Fatalf("Save grant: %v", err)
			}
			var (
				log   bytes.Buffer
				begun int
			)
			deps := resolved{Deps: Deps{
				Audit:        audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), audit.Discard()),
				Codes:        failingCodeProbe{backing.AuthorizationCodes(), tc.err},
				Grants:       backing.Grants(),
				PARs:         backing.PushedAuthRequests(),
				Transactions: refusedCommitStore{backing, &begun},
				Clock:        clock,
				AuthCodeTTL:  time.Minute,
				Issuer:       "https://op.example.com",
			}}
			req := &authorize.Request{
				ClientID: "client-1", ResponseType: "code", RedirectURI: "https://rp.example.com/cb", State: "state-1",
				Scope: []string{"openid"}, CodeChallenge: "challenge", CodeChallengeMethod: "S256",
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://op.example.com/authorize", http.NoBody)
			mintAndRedirect(w, r, deps, req, &store.Client{ID: "client-1"},
				&sessions.Active{Session: &store.Session{ID: "session-1", Subject: "user-1", ChooserGroupID: "group-1"}},
				authorizeHint{decision: decisionMint, grant: grant})

			if location := w.Header().Get("Location"); !strings.Contains(location, "error=server_error") {
				t.Errorf("answer = %d %q, want server_error sent to the client", w.Code, location)
			}
			if begun != 1 {
				t.Errorf("%d attempts, want 1", begun)
			}
			wrote := log.String()
			if got := strings.Count(wrote, "\n"); got != 1 {
				t.Errorf("%d log lines, want 1: %s", got, wrote)
			}
			if !strings.Contains(wrote, "broken pipe") {
				t.Errorf("log = %q does not name the commit error", wrote)
			}
			if got := strings.Contains(wrote, cause); got != tc.named {
				t.Errorf("log names the probe error = %v, want %v: %s", got, tc.named, wrote)
			}
		})
	}
}
