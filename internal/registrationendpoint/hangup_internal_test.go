//nolint:testpackage // drives the handler with Deps built by hand.
package registrationendpoint

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/storeadapter/patterns"
)

const (
	hangupIssuer   = "https://op.example.com"
	hangupClientID = "dyn-1"
	hangupRAT      = "registration-access-token"
)

// hangupStore ends the request after a chosen write and, like a database
// driver, refuses work on a cancelled context.
type hangupStore struct {
	store.ClientRegistry
	rats   store.RegistrationAccessTokenStore
	hangUp context.CancelFunc
	putErr error
}

func (s *hangupStore) DeleteClient(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	defer s.hangUp()
	return s.ClientRegistry.DeleteClient(ctx, id)
}

func (s *hangupStore) UpdateClient(ctx context.Context, c *store.Client) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.ClientRegistry.UpdateClient(ctx, c)
}

func (s *hangupStore) Put(context.Context, *store.RegistrationAccessToken) error {
	s.hangUp()
	return s.putErr
}

func (s *hangupStore) GetByClientID(ctx context.Context, id string) (*store.RegistrationAccessToken, error) {
	return s.rats.GetByClientID(ctx, id)
}

func (s *hangupStore) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.rats.Delete(ctx, id)
}

func newHangupStore(t *testing.T) (*hangupStore, *inmem.Store) {
	t.Helper()
	st := inmem.New()
	ctx := context.Background()
	if err := st.RegisterClient(ctx, &store.Client{
		ID: hangupClientID, ClientName: "before", Source: store.ClientSourceDynamic, PublicClient: true,
		TokenEndpointAuthMethod: "none", RedirectURIs: []string{"https://rp.example.com/cb"},
	}); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	if err := st.RegistrationAccessTokens().Put(ctx, &store.RegistrationAccessToken{
		ClientID: hangupClientID, HashedValue: patterns.Digest(hangupRAT),
		CreatedAt: time.Date(2026, 5, 3, 0, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return &hangupStore{ClientRegistry: st, rats: st.RegistrationAccessTokens()}, st
}

func (s *hangupStore) serve(t *testing.T, deps Deps, method, body string) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.hangUp = cancel
	deps.Issuer, deps.RegisterPath = hangupIssuer, "/register"
	deps.Clients, deps.RegistrationAccessTokens = s, s
	r := httptest.NewRequestWithContext(ctx, method, hangupIssuer+"/register/"+hangupClientID, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+hangupRAT)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	Handler(deps).ServeHTTP(w, r)
	return w
}

// TestDelete_CascadeOutlivesTheRequest hangs up right after the client row
// is gone: nothing could trigger the rest of the deletion again.
func TestDelete_CascadeOutlivesTheRequest(t *testing.T) {
	t.Parallel()
	s, st := newHangupStore(t)
	hookErr := errors.New("hook not called")
	s.serve(t, Deps{OnClientDeleted: func(ctx context.Context, _ string) error {
		hookErr = ctx.Err()
		return nil
	}}, http.MethodDelete, "")

	if _, err := st.RegistrationAccessTokens().GetByClientID(context.Background(), hangupClientID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("registration access token after deletion: err = %v, want ErrNotFound", err)
	}
	if hookErr != nil {
		t.Errorf("OnClientDeleted context: %v", hookErr)
	}
}

// TestUpdate_RollbackOutlivesTheRequest hangs up while the token rotation
// fails: the metadata must still go back to what the kept token manages.
func TestUpdate_RollbackOutlivesTheRequest(t *testing.T) {
	t.Parallel()
	s, st := newHangupStore(t)
	s.putErr = errors.New("write failed")
	w := s.serve(t, Deps{}, http.MethodPut,
		`{"redirect_uris":["https://rp.example.com/cb"],"token_endpoint_auth_method":"none","client_name":"after"}`)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500: %s", w.Code, w.Body)
	}
	c, err := st.GetClient(context.Background(), hangupClientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if c.ClientName != "before" {
		t.Errorf("client_name = %q, want the update rolled back", c.ClientName)
	}
}
