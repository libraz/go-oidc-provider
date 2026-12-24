package scenarios_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// foldingStore answers a lookup by *id in another case with the record of
// *id, as a database with a case-insensitive collation does.
//
// ratOf does the same for the client_id of a registration access token, so that
// a test can fold one of the two.
type foldingStore struct {
	*inmem.Store
	id, ratOf *string
}

func (s foldingStore) stored(id string) string { return fold(id, *s.id) }

func fold(id, stored string) string {
	if strings.EqualFold(id, stored) {
		return stored
	}
	return id
}

// newFoldingStore returns an empty store that folds the id it is later given.
func newFoldingStore() foldingStore { return foldingStore{inmem.New(), new(string), new(string)} }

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

func (s foldingStreams) GetByClient(ctx context.Context, id string) (*store.SSFStream, error) {
	return s.SSFStreamStore.GetByClient(ctx, s.fold.stored(id))
}

func (g foldingGrants) FindBySubjectClient(ctx context.Context, subject, clientID string) (*store.Grant, error) {
	return g.GrantClientLister.FindBySubjectClient(ctx, g.fold.stored(subject), g.fold.stored(clientID))
}

func (s foldingStore) RegistrationAccessTokens() store.RegistrationAccessTokenStore {
	return foldingRATs{s.Store.RegistrationAccessTokens(), s}
}

type foldingRATs struct {
	store.RegistrationAccessTokenStore
	fold foldingStore
}

func (r foldingRATs) GetByClientID(ctx context.Context, id string) (*store.RegistrationAccessToken, error) {
	return r.RegistrationAccessTokenStore.GetByClientID(ctx, fold(id, *r.fold.ratOf))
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

// registerVariants registers two dynamic clients whose IDs differ in case only,
// each with the registration access token "rat-" + its ID.
func registerVariants(t *testing.T, st foldingStore) (first, second string) {
	t.Helper()
	first, second = "rx-variant", "RX-VARIANT"
	hash, err := op.HashClientSecret(ssfSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	for _, id := range []string{first, second} {
		if err := st.RegisterClient(t.Context(), &store.Client{
			ID: id, SecretHash: hash, Source: store.ClientSourceDynamic, RedirectURIs: []string{ssfRedirectURI},
			Scopes: []string{"openid", "profile", "ssf.read", "ssf.manage"}, ResponseTypes: []string{"code"},
			GrantTypes: []string{"authorization_code", "client_credentials", txGrantType}, Resources: []string{txTargetAud},
			TokenEndpointAuthMethod: "client_secret_basic",
		}); err != nil {
			t.Fatalf("RegisterClient: %v", err)
		}
		digest := sha256.Sum256([]byte("rat-" + id))
		if err := st.Store.RegistrationAccessTokens().Put(t.Context(), &store.RegistrationAccessToken{
			ClientID: id, HashedValue: hex.EncodeToString(digest[:]), CreatedAt: time.Now(),
		}); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	return first, second
}

// TestSSF_StreamOfAnotherClientIsNotFound gives one client a stream. The client
// whose ID differs in case neither sees it nor is kept from its own, and does
// not take it along when it is deleted; the one event names the stream that may
// be left behind.
func TestSSF_StreamOfAnotherClientIsNotFound(t *testing.T) {
	t.Parallel()

	st := newFoldingStore()
	events := scenariokit.NewAuditCapture()
	tk := newSSFProvider(t, op.WithStore(st), op.WithAuditLogger(events.Logger()), op.WithDynamicRegistration(op.DynamicRegistration{}))
	owner, other := registerVariants(t, st)
	id := ssfCreateStream(t, tk, ssfManageToken(t, tk, owner), map[string]any{})
	*st.id = owner

	token := ssfManageToken(t, tk, other)
	if status, _, raw := ssfReq(t, tk, http.MethodGet, "/oidc/ssf/streams", &token, nil); status != http.StatusOK || strings.TrimSpace(string(raw)) != "[]" {
		t.Errorf("streams of the other client = %d %s, want 200 []", status, raw)
	}
	ssfCreateStream(t, tk, token, map[string]any{})
	resp := rmManage(t, tk, http.MethodDelete, tk.Server.URL+"/oidc/register/"+other, "rat-"+other, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE = %d, want 204", resp.StatusCode)
	}
	if _, err := st.Store.SSFStreams().Get(t.Context(), id); err != nil {
		t.Errorf("stream of the first client after the deletion of the other: %v", err)
	}
	if _, err := st.GetClient(t.Context(), other); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the deleted client: %v, want ErrNotFound", err)
	}
	failed := events.EventsByName(string(audit.DCRCascadeSSFStreamDeleteFailed))
	if len(failed) != 1 || strings.Contains(fmt.Sprint(failed), id) || strings.Contains(fmt.Sprint(failed), owner) {
		t.Errorf("events = %v, want one that names only the deleted client", failed)
	}
	if n := len(events.EventsByName(string(audit.SSFStreamDeleted))); n != 0 {
		t.Errorf("%d %s events, want none", n, audit.SSFStreamDeleted)
	}
}

// TestRegistrationManagement_TokenOfAnotherClientIsRefused manages one client
// with the registration access token of the other.
func TestRegistrationManagement_TokenOfAnotherClientIsRefused(t *testing.T) {
	t.Parallel()

	st := newFoldingStore()
	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithStore(st), op.WithDynamicRegistration(op.DynamicRegistration{})))
	owner, other := registerVariants(t, st)
	*st.ratOf = owner
	for _, tc := range []struct {
		method, clientID string
		want             int
	}{
		{http.MethodGet, owner, http.StatusOK},
		{http.MethodGet, other, http.StatusUnauthorized},
		{http.MethodDelete, other, http.StatusUnauthorized},
	} {
		resp := rmManage(t, tk, tc.method, tk.Server.URL+"/oidc/register/"+tc.clientID, "rat-"+owner, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.clientID, resp.StatusCode, tc.want)
		}
	}
	if _, err := st.GetClient(t.Context(), other); err != nil {
		t.Errorf("the other client: %v", err)
	}
}

// TestTokenExchange_GrantOfAnotherSubjectOrClientIsNotFound exchanges an ID
// Token over a store that answers with the wider grant of another subject, or
// of another client.
func TestTokenExchange_GrantOfAnotherSubjectOrClientIsNotFound(t *testing.T) {
	t.Parallel()

	const subject, otherSubject = "user-variant", "USER-VARIANT"
	for _, tc := range []string{"subject", "client"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			st := newFoldingStore()
			tk := testkit.NewProvider(t, testkit.WithOptions(op.WithStore(st), op.WithUserStore(st.Users()), op.WithTokenExchangeGrant(
				op.TokenExchangeGrant{Policy: txDecisionPolicy{decision: &op.TokenExchangeDecision{}}},
			)))
			wideClient, narrowClient := registerVariants(t, st)
			wideSubject, narrowSubject := subject, otherSubject
			if tc == "subject" {
				narrowClient = wideClient
			} else {
				narrowSubject = wideSubject
			}
			idToken := func(clientID, sub, scope string) string {
				st.PutUser(t.Context(), &store.User{Subject: sub})
				flow := scenariokit.RunCodeFlow(t, tk, sub, scenariokit.AuthorizeParams{
					ClientID: clientID, RedirectURI: ssfRedirectURI, Scope: scope, PKCE: scenariokit.NewPKCEPair(""),
				})
				_, body := variantToken(t, tk, clientID, url.Values{
					"grant_type": {"authorization_code"}, "code": {flow.Code}, "redirect_uri": {ssfRedirectURI},
					"code_verifier": {scenariokit.DefaultPKCEVerifier},
				})
				token, _ := body["id_token"].(string)
				if token == "" {
					t.Fatalf("no id_token for %s at %s: %v", sub, clientID, body)
				}
				return token
			}
			exchange := func(clientID, token string) (int, map[string]any) {
				return variantToken(t, tk, clientID, url.Values{
					"grant_type": {txGrantType}, "subject_token": {token}, "subject_token_type": {ijgIDTokType},
					"resource": {txTargetAud}, "scope": {"profile"},
				})
			}
			wide, narrow := idToken(wideClient, wideSubject, "openid profile"), idToken(narrowClient, narrowSubject, "openid")
			if tc == "subject" {
				*st.id = wideSubject
			} else {
				*st.id = wideClient
			}
			if status, body := exchange(wideClient, wide); status != http.StatusOK {
				t.Errorf("with its own grant = %d %v, want 200", status, body)
			}
			if status, body := exchange(narrowClient, narrow); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
				t.Errorf("with the grant of another %s = %d %v, want invalid_grant", tc, status, body)
			}
		})
	}
}

// TestAuthorize_GrantOfAnotherSubjectOrClientIsNotFound authorizes over a store
// that answers with the wider grant of another subject, or of another client.
// The request gets a grant of its own and the other one stays as it was.
func TestAuthorize_GrantOfAnotherSubjectOrClientIsNotFound(t *testing.T) {
	t.Parallel()

	for _, tc := range []string{"subject", "client"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			st := newFoldingStore()
			events := scenariokit.NewAuditCapture()
			tk := testkit.NewProvider(t, testkit.WithOptions(
				op.WithStore(st), op.WithUserStore(st.Users()), op.WithAuditLogger(events.Logger()),
			))
			clientID, otherClient := registerVariants(t, st)
			subject, otherSubject := "user-variant", "USER-VARIANT"
			if tc == "subject" {
				otherClient = clientID
				*st.id = otherSubject
			} else {
				otherSubject = subject
				*st.id = otherClient
			}
			st.PutUser(t.Context(), &store.User{Subject: subject})
			at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			other := &store.Grant{
				ID: "grant-other", Subject: otherSubject, ClientID: otherClient,
				Scope: []string{"openid", "profile"}, CreatedAt: at, UpdatedAt: at,
			}
			if err := st.Store.Grants().Save(t.Context(), other); err != nil {
				t.Fatalf("Save: %v", err)
			}

			flow := scenariokit.RunCodeFlow(t, tk, subject, scenariokit.AuthorizeParams{
				ClientID: clientID, RedirectURI: ssfRedirectURI, Scope: "openid", PKCE: scenariokit.NewPKCEPair(""),
			})
			if flow.Code == "" {
				t.Fatalf("authorize = %+v, want a code", flow)
			}

			got, err := st.Store.Grants().FindBySubjectClient(t.Context(), subject, clientID)
			if err != nil {
				t.Fatalf("no grant of its own: %v", err)
			}
			if got.ID == other.ID || got.Subject != subject || got.ClientID != clientID || strings.Join(got.Scope, " ") != "openid" {
				t.Errorf("grant = %+v, want a new one with the scope of this request", got)
			}
			kept, err := st.Store.Grants().Find(t.Context(), other.ID)
			if err != nil {
				t.Fatalf("the other grant: %v", err)
			}
			if kept.Subject != otherSubject || kept.ClientID != otherClient || !kept.UpdatedAt.Equal(at) || strings.Join(kept.Scope, " ") != "openid profile" {
				t.Errorf("the other grant became %+v", kept)
			}
			if n := len(events.EventsByName(string(audit.EndpointServerError))); n != 0 {
				t.Errorf("%d %s events, want none", n, audit.EndpointServerError)
			}
		})
	}
}

// withdrawingStore is a [foldingStore] whose user withdraws the consent for
// *own right after the OP read it. A later lookup finds the grant of *other.
type withdrawingStore struct {
	foldingStore
	own, other *string
}

func (s withdrawingStore) Grants() store.GrantStore {
	return withdrawingGrants{s.foldingStore.Grants().(foldingGrants), s}
}

type withdrawingGrants struct {
	foldingGrants
	st withdrawingStore
}

func (g withdrawingGrants) FindBySubjectClient(ctx context.Context, subject, clientID string) (*store.Grant, error) {
	found, err := g.foldingGrants.FindBySubjectClient(ctx, subject, clientID)
	if err != nil || found.ID != *g.st.own {
		return found, err
	}
	*g.st.id = *g.st.other
	return found, g.Delete(ctx, found.ID)
}

// TestAuthorize_WithdrawnConsentIsNotReplacedByAnotherGrant withdraws the
// consent between the step that skips the consent screen for it and the check
// before the code. The wider grant of another owner does not stand in.
func TestAuthorize_WithdrawnConsentIsNotReplacedByAnotherGrant(t *testing.T) {
	t.Parallel()

	for _, tc := range []string{"subject", "client"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			st := withdrawingStore{newFoldingStore(), new(string), new(string)}
			tk := testkit.NewProvider(t, testkit.WithOptions(op.WithStore(st), op.WithUserStore(st.Users())))
			clientID, otherClient := registerVariants(t, st.foldingStore)
			subject, otherSubject := "user-variant", "USER-VARIANT"
			if tc == "subject" {
				otherClient, *st.other = clientID, otherSubject
			} else {
				otherSubject, *st.other = subject, otherClient
			}
			st.PutUser(t.Context(), &store.User{Subject: subject})
			signIn := func() scenariokit.CodeFlowResult {
				return scenariokit.RunCodeFlow(t, tk, subject, scenariokit.AuthorizeParams{
					ClientID: clientID, RedirectURI: ssfRedirectURI, Scope: "openid", PKCE: scenariokit.NewPKCEPair(""),
				})
			}
			if flow := signIn(); flow.Code == "" {
				t.Fatalf("first sign-in = %+v, want a code", flow)
			}
			own, err := st.Store.Grants().FindBySubjectClient(t.Context(), subject, clientID)
			if err != nil {
				t.Fatalf("own grant: %v", err)
			}
			if err := st.Store.Grants().Save(t.Context(), &store.Grant{
				ID: "grant-other", Subject: otherSubject, ClientID: otherClient, Scope: []string{"openid", "profile"},
			}); err != nil {
				t.Fatalf("Save: %v", err)
			}

			*st.own = own.ID
			if flow := signIn(); flow.Code != "" || flow.Error != "access_denied" {
				t.Errorf("sign-in with the consent withdrawn = %+v, want access_denied", flow)
			}
			if *st.id != *st.other {
				t.Error("the OP did not read the user's own grant, so nothing was withdrawn")
			}
			if g, err := st.Store.Grants().FindBySubjectClient(t.Context(), subject, clientID); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("own grant = %+v, %v; want none", g, err)
			}
		})
	}
}

// variantToken posts form to /token as one of the [registerVariants] clients.
func variantToken(t *testing.T, tk *testkit.Provider, clientID string, form url.Values) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tk.Server.URL+"/oidc/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, ssfSecret)
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("POST /token: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, scenariokit.DecodeJSON(t, resp)
}
