package scenarios_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// foldingStore answers a lookup by *id in another case with the record of
// *id, as a database with a case-insensitive collation does.
type foldingStore struct {
	*inmem.Store
	id *string
}

func (s foldingStore) stored(id string) string {
	if strings.EqualFold(id, *s.id) {
		return *s.id
	}
	return id
}

// newFoldingStore returns an empty store that folds the id it is later given.
func newFoldingStore() foldingStore { return foldingStore{inmem.New(), new(string)} }

// adopt copies a client from tk's own store, which the provider does not read.
func (s foldingStore) adopt(t *testing.T, tk *testkit.Provider, clientID string) {
	t.Helper()
	c, err := tk.Store.Clients().GetClient(t.Context(), clientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if err := s.RegisterClient(t.Context(), c); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
}

func (s foldingStore) Grants() store.GrantStore {
	return foldingGrants{s.Store.Grants().(store.GrantClientLister), s}
}

func (s foldingStore) SSFStreams() store.SSFStreamStore {
	return foldingStreams{s.Store.SSFStreams(), s}
}

func (s foldingStore) BeginTx(ctx context.Context) (store.Tx, error) {
	tx, err := s.Store.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	return foldingTx{tx, s}, nil
}

type foldingTx struct {
	store.Tx
	fold foldingStore
}

func (t foldingTx) Grants() store.GrantStore {
	return foldingGrants{t.Tx.Grants().(store.GrantClientLister), t.fold}
}

type foldingGrants struct {
	store.GrantClientLister
	fold foldingStore
}

func (g foldingGrants) Find(ctx context.Context, id string) (*store.Grant, error) {
	return g.GrantClientLister.Find(ctx, g.fold.stored(id))
}

type foldingStreams struct {
	store.SSFStreamStore
	fold foldingStore
}

func (s foldingStreams) Get(ctx context.Context, id string) (*store.SSFStream, error) {
	return s.SSFStreamStore.Get(ctx, s.fold.stored(id))
}

// TestGrantManagement_GrantIDInAnotherCaseIsNotFound sends the client's own
// grant_id in another case, over a store that takes it for the stored one. It
// names no grant, and the client must not be able to cause a server_error.
func TestGrantManagement_GrantIDInAnotherCaseIsNotFound(t *testing.T) {
	t.Parallel()

	hash, err := op.HashClientSecret(gmSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	st := newFoldingStore()
	events := scenariokit.NewAuditCapture()
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithStore(st), op.WithAuditLogger(events.Logger()),
		op.WithGrantManagement(op.GrantManagement{Actions: []op.GrantManagementAction{
			op.GrantActionCreate, op.GrantActionReplace, op.GrantActionMerge, op.GrantActionQuery, op.GrantActionRevoke,
		}}),
	))
	tk.RegisterClient(t, testkit.ClientFixture{
		ID: gmClientID, SecretHash: hash, RedirectURIs: []string{gmCallback},
		Scopes: []string{"openid", "profile"}, TokenEndpointAuthMethod: "client_secret_basic",
	})
	st.adopt(t, tk, gmClientID)
	env := &gmEnv{tk: tk}
	grantID, _ := env.authorizeGrant(t, "create", "", "openid").Raw["grant_id"].(string)
	*st.id = grantID
	variant := strings.ToUpper(grantID)
	if variant == grantID {
		t.Fatalf("grant_id %q has no letter to change", grantID)
	}

	for _, action := range []string{"replace", "merge"} {
		flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
			ClientID: gmClientID, RedirectURI: gmCallback, Scope: "openid profile", PKCE: scenariokit.NewPKCEPair(""),
			Extra: url.Values{"grant_management_action": {action}, "grant_id": {variant}},
		})
		if flow.Error != "invalid_grant" {
			t.Errorf("%s: %+v, want invalid_grant", action, flow)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		if status, _ := env.endpoint(t, method, variant, gmClientID, gmSecret); status != http.StatusNotFound {
			t.Errorf("%s with the variant = %d, want 404", method, status)
		}
	}
	if status, _ := env.endpoint(t, http.MethodGet, grantID, gmClientID, gmSecret); status != http.StatusOK {
		t.Errorf("GET with the grant_id = %d, want 200", status)
	}
	if n := len(events.EventsByName(string(audit.EndpointServerError))); n != 0 {
		t.Errorf("%d %s events, want none", n, audit.EndpointServerError)
	}
}

// TestSSF_StreamIDInAnotherCaseIsNotFound is the same for a stream_id.
func TestSSF_StreamIDInAnotherCaseIsNotFound(t *testing.T) {
	t.Parallel()

	st := newFoldingStore()
	tk := newSSFProvider(t, op.WithStore(st))
	st.adopt(t, tk, ssfRxA)
	token := ssfManageToken(t, tk, ssfRxA)
	id := ssfCreateStream(t, tk, token, map[string]any{})
	*st.id = id
	for streamID, want := range map[string]int{id: http.StatusOK, strings.ToUpper(id): http.StatusNotFound} {
		if status, body := ssfDoJSON(t, tk, http.MethodGet, "/oidc/ssf/streams?stream_id="+streamID, token, nil); status != want {
			t.Errorf("GET stream %q = %d %v, want %d", streamID, status, body, want)
		}
		if status, body := ssfDoJSON(t, tk, http.MethodPost, "/oidc/ssf/poll/"+streamID, token,
			map[string]any{"returnImmediately": true}); status != want {
			t.Errorf("poll %q = %d %v, want %d", streamID, status, body, want)
		}
	}
}
