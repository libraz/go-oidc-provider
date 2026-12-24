package authorizeendpoint_test

import (
	"context"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authorizeendpoint"
	"github.com/libraz/go-oidc-provider/internal/sessions"
	"github.com/libraz/go-oidc-provider/op/store"
)

// slowGrantReads lets a second pass after every grant read of a transaction.
type slowGrantReads struct {
	store.Transactional
	clock *fakeClock
	reads *int
}

func (s slowGrantReads) BeginTx(ctx context.Context) (store.Tx, error) {
	tx, err := s.Transactional.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	return slowGrantTx{tx, s}, nil
}

type slowGrantTx struct {
	store.Tx
	slow slowGrantReads
}

func (tx slowGrantTx) Grants() store.GrantStore { return slowGrants{tx.Tx.Grants(), tx.slow} }

type slowGrants struct {
	store.GrantStore
	slow slowGrantReads
}

func (g slowGrants) wait() {
	*g.slow.reads++
	g.slow.clock.now = g.slow.clock.now.Add(time.Second)
}

func (g slowGrants) Find(ctx context.Context, id string) (*store.Grant, error) {
	defer g.wait()
	return g.GrantStore.Find(ctx, id)
}

func (g slowGrants) FindBySubjectClient(ctx context.Context, subject, clientID string) (*store.Grant, error) {
	defer g.wait()
	return g.GrantStore.FindBySubjectClient(ctx, subject, clientID)
}

// TestAuthorize_CodeIsNoNewerThanItsGrantRead checks every exit that issues a
// code. A revocation that deletes the grant after the read closes it at a later
// time than the code's, and so refuses the code.
func TestAuthorize_CodeIsNoNewerThanItsGrantRead(t *testing.T) {
	t.Parallel()

	arm := func(h *testHarness) (issuedBy time.Time, reads *int) {
		reads = new(int)
		h.deps.Transactions = slowGrantReads{h.store, h.clock, reads}
		h.handler = authorizeendpoint.Handler(h.deps)
		return h.clock.now, reads
	}
	check := func(t *testing.T, h *testHarness, codeID string, issuedBy time.Time, reads int) {
		t.Helper()
		if reads == 0 {
			t.Fatal("no grant was read in the transaction")
		}
		code, err := h.store.AuthorizationCodes().Find(t.Context(), codeID)
		if err != nil {
			t.Fatalf("AuthorizationCodes.Find: %v", err)
		}
		if code.CreatedAt.After(issuedBy) {
			t.Errorf("code issued at %v, after its grant was read at %v", code.CreatedAt, issuedBy)
		}
	}

	t.Run("after a page", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		flow := startCompletionFlow(t, h)
		issuedBy, reads := arm(h)
		check(t, h, codeFromRedirect(t, submitCompletion(t, h, flow)), issuedBy, *reads)
	})
	for name, autoGrant := range map[string]bool{"existing grant": false, "first-party grant": true} {
		t.Run("without a page/"+name, func(t *testing.T) {
			t.Parallel()
			h := newFirstPartyHarness(t)
			session := establishFresh(t, h.sessionMgr, sessions.Login{
				Subject: "user-fp", AuthTime: h.clock.now.Add(-time.Minute), AMR: []string{"pwd"},
			}, h.clock.now)
			if !autoGrant {
				if err := h.store.Grants().Save(t.Context(), &store.Grant{
					ID: "grant-1", Subject: "user-fp", ClientID: "client-1",
					Scope:    []string{"openid", "profile", "email", "offline_access"},
					AuthTime: h.clock.now.Add(-time.Minute), AMR: []string{"pwd"},
					CreatedAt: h.clock.now, UpdatedAt: h.clock.now,
				}); err != nil {
					t.Fatalf("Grants.Save: %v", err)
				}
			}
			issuedBy, reads := arm(h.testHarness)
			rr := doSilentAuthorize(t, h, session.Cookie, goodAuthorizeValues())
			check(t, h.testHarness, codeFromRedirect(t, rr), issuedBy, *reads)
		})
	}
}
