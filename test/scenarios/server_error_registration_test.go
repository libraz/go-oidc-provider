package scenarios_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/store"
)

func (s faultStore) RegisterClient(ctx context.Context, c *store.Client) error {
	if err := s.faults.check("client.register"); err != nil {
		return err
	}
	return s.Store.RegisterClient(ctx, c)
}

func (s faultStore) CompareAndSwapClient(ctx context.Context, c *store.Client, previous, next *store.RegistrationAccessToken) error {
	if err := s.faults.check("client.swap"); err != nil {
		return err
	}
	return s.Store.CompareAndSwapClient(ctx, c, previous, next)
}

func (s faultStore) DeleteClient(ctx context.Context, id string) error {
	if err := s.faults.check("client.delete"); err != nil {
		return err
	}
	return s.Store.DeleteClient(ctx, id)
}

func (s faultStore) GetClient(ctx context.Context, id string) (*store.Client, error) {
	if err := s.faults.check("client.get"); err != nil {
		return nil, err
	}
	return s.Store.GetClient(ctx, id)
}

func (s faultStore) InitialAccessTokens() store.InitialAccessTokenStore {
	return faultInitialTokens{s.Store.InitialAccessTokens(), s.faults}
}

func (s faultStore) RegistrationAccessTokens() store.RegistrationAccessTokenStore {
	return faultRegistrationTokens{s.Store.RegistrationAccessTokens(), s.faults}
}

type faultInitialTokens struct {
	store.InitialAccessTokenStore
	faults *storeFaults
}

func (s faultInitialTokens) GetByHash(ctx context.Context, hash string) (*store.InitialAccessToken, error) {
	if err := s.faults.check("iat.find"); err != nil {
		return nil, err
	}
	return s.InitialAccessTokenStore.GetByHash(ctx, hash)
}

func (s faultInitialTokens) IncrementUses(ctx context.Context, id string) (int, error) {
	if err := s.faults.check("iat.use"); err != nil {
		return 0, err
	}
	return s.InitialAccessTokenStore.IncrementUses(ctx, id)
}

type faultRegistrationTokens struct {
	store.RegistrationAccessTokenStore
	faults *storeFaults
}

func (s faultRegistrationTokens) Put(ctx context.Context, t *store.RegistrationAccessToken) error {
	if err := s.faults.check("rat.save"); err != nil {
		return err
	}
	return s.RegistrationAccessTokenStore.Put(ctx, t)
}

func (s faultRegistrationTokens) GetByClientID(ctx context.Context, id string) (*store.RegistrationAccessToken, error) {
	if err := s.faults.check("rat.find"); err != nil {
		return nil, err
	}
	return s.RegistrationAccessTokenStore.GetByClientID(ctx, id)
}

// register sends a registration request under token.
func (f *serverErrorFixture) register(t *testing.T, method, path, token string, body map[string]any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, f.tk.Server.URL+"/oidc/register"+path, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("%s /register%s: %v", method, path, err)
	}
	return resp
}

// TestServerErrorEvent_Registration fails every store call of client
// registration and management. A client is named once the request proved
// which one it manages.
func TestServerErrorEvent_Registration(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, method, call, stage string
		known, spent              bool
	}{
		{name: "initial token lookup", method: http.MethodPost, call: "iat.find", stage: "initial_token_lookup"},
		{name: "client save", method: http.MethodPost, call: "client.register", stage: "client_save"},
		{name: "registration token save", method: http.MethodPost, call: "rat.save", stage: "registration_token_save"},
		{name: "initial token use", method: http.MethodPost, call: "iat.use", stage: "initial_token_redeem", spent: true},
		{name: "client lookup", method: http.MethodGet, call: "client.get", stage: "client_lookup"},
		{name: "registration token lookup", method: http.MethodGet, call: "rat.find", stage: "registration_token_lookup"},
		{name: "update", method: http.MethodPut, call: "client.swap", stage: "client_save", known: true, spent: true},
		{name: "deletion", method: http.MethodDelete, call: "client.delete", stage: "client_delete", known: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, op.WithDynamicRegistration(op.DynamicRegistration{}))
			issued, err := f.tk.OP.IssueInitialAccessToken(t.Context(), op.InitialAccessTokenSpec{MaxUses: 2})
			if err != nil {
				t.Fatalf("IssueInitialAccessToken: %v", err)
			}
			metadata := map[string]any{"redirect_uris": []string{"https://new.example/cb"}, "token_endpoint_auth_method": "none"}
			path, token, clientID := "", issued.Value, ""
			if tc.method != http.MethodPost {
				resp := f.register(t, http.MethodPost, "", token, metadata)
				defer resp.Body.Close()
				var created struct {
					ClientID string `json:"client_id"`
					Token    string `json:"registration_access_token"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&created); err != nil || resp.StatusCode != http.StatusCreated {
					t.Fatalf("register = %d, %v", resp.StatusCode, err)
				}
				path, token, metadata["client_id"] = "/"+created.ClientID, created.Token, created.ClientID
				if tc.known {
					clientID = created.ClientID
				}
			}
			f.faults.arm(tc.call, errors.New(storeFaultText))
			resp := f.register(t, tc.method, path, token, metadata)
			defer resp.Body.Close()
			requireWire(t, resp, http.StatusInternalServerError, `{"error":"server_error"}`)
			requireServerErrorEvent(t, f.events, "registration", tc.stage, clientID, !tc.spent)
		})
	}
}

// TestServerErrorEvent_TokenExchangeRegistry fails the lookup behind a
// subject_token or an actor_token. The token was not judged, so the client is
// not told that it is unusable.
func TestServerErrorEvent_TokenExchangeRegistry(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, call string
		format     op.AccessTokenFormat
		actor      bool
	}{
		{"jwt", "closure.read", op.AccessTokenFormatJWT, false},
		{"opaque", "opaque.find", op.AccessTokenFormatOpaque, false},
		{"jwt actor", "closure.read", op.AccessTokenFormatJWT, true},
		{"opaque actor", "opaque.find", op.AccessTokenFormatOpaque, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t,
				op.WithTokenExchangeGrant(op.TokenExchangeGrant{Policy: txDecisionPolicy{decision: &op.TokenExchangeDecision{}}}),
				op.WithAccessTokenFormat(tc.format),
			)
			form, readable := f.exchangeForm(t), 0
			if tc.actor {
				form.Set("actor_token", form.Get("subject_token"))
				form.Set("actor_token_type", txTokenTypeAT)
				readable = 1 // the subject_token is judged first
			}
			f.faults.armAfter(readable, tc.call, errors.New(storeFaultText))
			resp := f.post(t, "/token", form, nil)
			defer resp.Body.Close()
			requireWire(t, resp, http.StatusInternalServerError, `{"error":"server_error"}`)
			requireServerErrorEvent(t, f.events, "token", "custom_grant", f.client.ID, true)
			requireOwnEvent(t, f.events, audit.TokenExchangeSubjectTokenRegistryError, "is_subject="+strconv.FormatBool(!tc.actor))
		})
	}
}
