package scenarios_test

import (
	"context"
	"net/http/cookiejar"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// nilGrantStore answers FindBySubjectClient with no record and no error once
// absent is set.
type nilGrantStore struct {
	*inmem.Store
	absent *atomic.Bool
}

func (s nilGrantStore) Grants() store.GrantStore {
	return nilGrants{s.Store.Grants().(store.GrantClientLister), s.absent}
}

func (s nilGrantStore) BeginTx(ctx context.Context) (store.Tx, error) {
	tx, err := s.Store.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	return nilGrantTx{tx, s.absent}, nil
}

type nilGrantTx struct {
	store.Tx
	absent *atomic.Bool
}

func (t nilGrantTx) Grants() store.GrantStore {
	return nilGrants{t.Tx.Grants().(store.GrantClientLister), t.absent}
}

type nilGrants struct {
	store.GrantClientLister
	absent *atomic.Bool
}

func (g nilGrants) FindBySubjectClient(ctx context.Context, subject, clientID string) (*store.Grant, error) {
	if g.absent.Load() {
		return nil, nil //nolint:nilnil // the contract breach under test.
	}
	return g.GrantClientLister.FindBySubjectClient(ctx, subject, clientID)
}

// TestAuthorize_NilGrantRecordIsNotFound reads a nil record without an error as
// [store.ErrNotFound], as the store package documents: the user is asked for
// consent and a new grant is created.
func TestAuthorize_NilGrantRecordIsNotFound(t *testing.T) {
	t.Parallel()

	st := nilGrantStore{inmem.New(), new(atomic.Bool)}
	events := scenariokit.NewAuditCapture()
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithStore(st), op.WithUserStore(st.Users()), op.WithAuditLogger(events.Logger()),
	))
	clientID, _ := registerVariants(t, foldingStore{Store: st.Store})
	const subject = "user-nil-grant"
	st.PutUser(t.Context(), &store.User{Subject: subject})
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	browser := tk.HTTPClient(jar)
	authorize := func(extra url.Values) scenariokit.CodeFlowResult {
		return scenariokit.RunCodeFlowWithClient(t, tk, browser, subject, scenariokit.AuthorizeParams{
			ClientID: clientID, RedirectURI: ssfRedirectURI, Scope: "openid", PKCE: scenariokit.NewPKCEPair(""), Extra: extra,
		})
	}

	silent := url.Values{"prompt": {"none"}}
	if flow := authorize(nil); flow.Code == "" {
		t.Fatalf("first authorization = %+v, want a code", flow)
	}
	if flow := authorize(silent); flow.Code == "" {
		t.Fatalf("prompt=none with the grant = %+v, want a code", flow)
	}
	st.absent.Store(true)
	if flow := authorize(silent); flow.Error != "consent_required" {
		t.Errorf("prompt=none = %+v, want consent_required", flow)
	}
	if flow := authorize(nil); flow.Code == "" {
		t.Errorf("authorization = %+v, want a code", flow)
	}

	grants, err := st.Store.Grants().ListBySubject(t.Context(), subject)
	if err != nil {
		t.Fatalf("ListBySubject: %v", err)
	}
	if len(grants) != 2 {
		t.Errorf("%d grants, want the first and a new one", len(grants))
	}
	if n := len(events.EventsByName(string(audit.EndpointServerError))); n != 0 {
		t.Errorf("%d %s events, want none", n, audit.EndpointServerError)
	}
}
