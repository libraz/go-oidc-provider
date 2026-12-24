package authorizeendpoint_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/authorizeendpoint"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
)

// beforeTx runs hook before every transaction, which is after the request was
// decided and before its grant is read again.
type beforeTx struct {
	store.Transactional
	hook func()
	wrap func(store.GrantStore) store.GrantStore
}

func (b beforeTx) BeginTx(ctx context.Context) (store.Tx, error) {
	b.hook()
	tx, err := b.Transactional.BeginTx(ctx)
	if err != nil || b.wrap == nil {
		return tx, err
	}
	return wrappedGrantTx{tx, b.wrap}, nil
}

type wrappedGrantTx struct {
	store.Tx
	wrap func(store.GrantStore) store.GrantStore
}

func (tx wrappedGrantTx) Grants() store.GrantStore { return tx.wrap(tx.Tx.Grants()) }

type brokenGrantReads struct{ store.GrantStore }

func (brokenGrantReads) Find(context.Context, string) (*store.Grant, error) {
	return nil, errors.New("grant store down")
}

// staleGrants keeps answering with a grant that is gone.
type staleGrants struct {
	store.GrantStore
	grant store.Grant
}

func (s staleGrants) FindBySubjectClient(context.Context, string, string) (*store.Grant, error) {
	g := s.grant
	return &g, nil
}

// The user takes the consent back while a request that needs no page is being
// answered. The request gets what it would have got a moment later, and the OP
// reports no fault of its own.
func TestAuthorize_ConsentEndsBeforeTheSilentMint(t *testing.T) {
	t.Parallel()
	const page = "a page"
	type change func(t *testing.T, h *testHarness, g store.Grant)
	deleted := func(t *testing.T, h *testHarness, g store.Grant) {
		if err := h.store.Grants().Delete(t.Context(), g.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Errorf("Grants.Delete: %v", err)
		}
	}
	scoped := func(scope ...string) change {
		return func(t *testing.T, h *testHarness, g store.Grant) {
			g.Scope = scope
			if err := h.store.Grants().Save(t.Context(), &g); err != nil {
				t.Errorf("Grants.Save: %v", err)
			}
		}
	}
	for name, tc := range map[string]struct {
		prompt string
		change change
		stale  bool
		broken bool
		want   string // error on the redirect, a page, or a code when empty
	}{
		"prompt=none, grant deleted":             {prompt: "none", change: deleted, want: "consent_required"},
		"prompt=none, scope cleared":             {prompt: "none", change: scoped(), want: "consent_required"},
		"prompt=none, scope narrowed":            {prompt: "none", change: scoped("openid"), want: "consent_required"},
		"prompt=none, unrelated scope withdrawn": {prompt: "none", change: scoped("openid", "profile")},
		"grant deleted":                          {change: deleted, want: page},
		"scope cleared":                          {change: scoped(), want: page},
		"grant deleted, lookup is stale":         {change: deleted, stale: true, want: "consent_required"},
		"prompt=none, store fails":               {prompt: "none", broken: true, want: "server_error"},
		"store fails":                            {broken: true, want: "server_error"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			emitter := audit.LogCause(slog.New(slog.NewTextHandler(&log, nil)), audit.Discard())
			h := newHarness(t, func(d *authorizeendpoint.Deps) { d.Audit = emitter })
			session := establishFresh(t, h.sessionMgr, sessions.Login{
				Subject: "user-1", AuthTime: h.clock.now.Add(-time.Minute), AMR: []string{"pwd"},
			}, h.clock.now)
			grant := store.Grant{
				ID: "grant-1", Subject: "user-1", ClientID: "client-1", Scope: []string{"openid", "profile", "email"},
				AuthTime: h.clock.now.Add(-time.Minute), AMR: []string{"pwd"}, CreatedAt: h.clock.now, UpdatedAt: h.clock.now,
			}
			if err := h.store.Grants().Save(t.Context(), &grant); err != nil {
				t.Fatalf("Grants.Save: %v", err)
			}
			tx := beforeTx{Transactional: h.store, hook: func() {
				if tc.change != nil {
					tc.change(t, h, grant)
				}
			}}
			if tc.broken {
				tx.wrap = func(g store.GrantStore) store.GrantStore { return brokenGrantReads{g} }
			}
			h.deps.Transactions = tx
			if tc.stale {
				h.deps.Grants = staleGrants{h.store.Grants(), grant}
			}
			h.handler = authorizeendpoint.Handler(h.deps)

			values := goodAuthorizeValues()
			if tc.prompt != "" {
				values.Set("prompt", tc.prompt)
			}
			rr := doSilentAuthorize(t, &firstPartyHarness{testHarness: h}, session.Cookie, values)
			if rr.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302; body=%s", rr.Code, rr.Body.String())
			}
			location, err := url.Parse(rr.Header().Get("Location"))
			if err != nil {
				t.Fatalf("Location: %v", err)
			}
			got := location.Query().Get("error")
			switch {
			case strings.HasPrefix(location.Path, h.interactionPth):
				got = page
			case got == "" && location.Query().Get("code") == "":
				t.Fatalf("Location %q carries neither a code nor an error", location)
			}
			if got != tc.want {
				t.Errorf("answer = %q, want %q; Location %q", got, tc.want, location)
			}
			if fault := strings.Contains(log.String(), "level=ERROR"); fault != (tc.want == "server_error") {
				t.Errorf("fault logged = %t with answer %q: %s", fault, got, log.String())
			}
		})
	}
}
