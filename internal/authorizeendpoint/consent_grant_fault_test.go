package authorizeendpoint_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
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
// With leave set, it calls that and answers as a store whose caller left.
type grantFaultStore struct {
	*inmem.Store
	armed *atomic.Bool
	leave func()
}

func (s grantFaultStore) Grants() store.GrantStore {
	return grantFaultGrants{s.Store.Grants().(store.GrantClientLister), s}
}

type grantFaultGrants struct {
	store.GrantClientLister
	from grantFaultStore
}

func (s grantFaultGrants) FindBySubjectClient(ctx context.Context, subject, clientID string) (*store.Grant, error) {
	if s.from.armed.Load() {
		if s.from.leave != nil {
			s.from.leave()
			<-ctx.Done()
			return nil, ctx.Err()
		}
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
				op.WithStore(grantFaultStore{Store: backing, armed: armed}),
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

// leavingTransport sends each request under ctx and answers one the caller gave
// up on with an empty page.
type leavingTransport struct {
	ctx  context.Context //nolint:containedctx // the caller of this one test client.
	next http.RoundTripper
}

func (l leavingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(r.WithContext(l.ctx))
	if errors.Is(err, context.Canceled) {
		return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	}
	return resp, err
}

// TestConsent_LogsNoFaultWhenTheCallerLeft closes the browser while the grant
// is read. The store was told to stop and did not fail.
func TestConsent_LogsNoFaultWhenTheCallerLeft(t *testing.T) {
	t.Parallel()

	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	armed, backing, log := &atomic.Bool{}, inmem.New(), &syncBuffer{}
	f := newE2EFlow(t, "rp-grant-left", testkit.WithOptions(
		op.WithStore(grantFaultStore{Store: backing, armed: armed, leave: leave}),
		op.WithUserStore(backing.Users()),
		op.WithLogger(slog.New(slog.NewTextHandler(log, nil))),
		op.WithAuditLogger(slog.New(slog.DiscardHandler)),
	))
	if err := backing.RegisterClient(t.Context(), f.rp); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	backing.PutUser(t.Context(), &store.User{Subject: switchSubjectFirst})
	loc := f.authorize(t, f.values())
	armed.Store(true)
	f.client.Transport = leavingTransport{ctx, f.client.Transport}

	resp, _ := f.submitSubject(t, f.interactionURL(loc), switchSubjectFirst)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || ctx.Err() == nil {
		t.Fatalf("status = %d, want the request given up during the grant read", resp.StatusCode)
	}
	// Close waits for the handler.
	f.tk.Server.Close()
	if out := log.String(); strings.Contains(out, "grant_lookup") || strings.Contains(out, context.Canceled.Error()) {
		t.Errorf("log = %q, want no store fault", out)
	}
}
