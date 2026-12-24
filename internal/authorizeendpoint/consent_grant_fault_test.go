package authorizeendpoint_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const grantFaultText = "dial tcp 10.1.2.3:5432: connection refused"

// grantFaultStore cannot look up a grant by subject and client once armed.
type grantFaultStore struct {
	*inmem.Store
	armed *atomic.Bool
}

func (s grantFaultStore) Grants() store.GrantStore {
	return grantFaultGrants{s.Store.Grants().(store.GrantClientLister), s.armed}
}

type grantFaultGrants struct {
	store.GrantClientLister
	armed *atomic.Bool
}

func (s grantFaultGrants) FindBySubjectClient(ctx context.Context, subject, clientID string) (*store.Grant, error) {
	if s.armed.Load() {
		return nil, errors.New(grantFaultText)
	}
	return s.GrantClientLister.FindBySubjectClient(ctx, subject, clientID)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestConsent_LogsAGrantStoreFault signs a user in while the grant of the
// client cannot be read. The user is asked for consent as if there were no
// grant, so the log is the only sign of the fault.
func TestConsent_LogsAGrantStoreFault(t *testing.T) {
	t.Parallel()

	for name, fault := range map[string]bool{"store fault": true, "no grant": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			armed, backing, log := &atomic.Bool{}, inmem.New(), &syncBuffer{}
			f := newE2EFlow(t, "rp-grant-fault", testkit.WithOptions(
				op.WithStore(grantFaultStore{backing, armed}),
				op.WithUserStore(backing.Users()),
				op.WithLogger(slog.New(slog.NewTextHandler(log, nil))),
				op.WithAuditLogger(slog.New(slog.DiscardHandler)),
			))
			if err := backing.RegisterClient(t.Context(), f.rp); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			backing.PutUser(t.Context(), &store.User{Subject: switchSubjectFirst})
			loc := f.authorize(t, f.values())
			armed.Store(fault)
			before := len(log.String())

			resp, _ := f.submitSubject(t, f.interactionURL(loc), switchSubjectFirst)
			defer resp.Body.Close()
			prompted, _, err := testkit.IsConsentPrompt(resp)
			if err != nil {
				t.Fatalf("inspect consent prompt: %v", err)
			}
			if !prompted {
				t.Fatalf("status = %d, want the consent screen", resp.StatusCode)
			}
			wrote := log.String()[before:]
			if !fault {
				if wrote != "" {
					t.Errorf("log = %q, want nothing", wrote)
				}
				return
			}
			if got := strings.Count(wrote, "\n"); got != 1 {
				t.Errorf("%d log lines, want 1: %s", got, wrote)
			}
			for _, want := range []string{"level=ERROR", "client_id=rp-grant-fault", "endpoint=", "failure_stage=grant_lookup", grantFaultText} {
				if !strings.Contains(wrote, want) {
					t.Errorf("log = %q, want %q in it", wrote, want)
				}
			}
		})
	}
}
