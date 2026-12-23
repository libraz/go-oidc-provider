//nolint:testpackage // drives the handler with Deps built by hand.
package registrationendpoint

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/remotecache"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

func postRegistration(ctx context.Context, deps Deps, body string) *httptest.ResponseRecorder {
	deps.Issuer, deps.RegisterPath, deps.Open = hangupIssuer, "/register", true
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, hangupIssuer+"/register", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	Handler(deps).ServeHTTP(w, r)
	return w
}

// registeredIDs records the client ids that reach the registry.
type registeredIDs struct {
	*hangupStore
	ids []string
}

func (s *registeredIDs) RegisterClient(ctx context.Context, c *store.Client) error {
	s.ids = append(s.ids, c.ID)
	return s.hangupStore.RegisterClient(ctx, c)
}

// TestRegister_RollbackOutlivesTheRequest hangs up while the token write
// fails: the client nobody holds a token for must not stay registered.
func TestRegister_RollbackOutlivesTheRequest(t *testing.T) {
	t.Parallel()
	inner, st := newHangupStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inner.hangUp, inner.putErr = cancel, errors.New("write failed")
	s := &registeredIDs{hangupStore: inner}
	w := postRegistration(ctx, Deps{Clients: s, RegistrationAccessTokens: s},
		`{"redirect_uris":["https://rp.example.com/cb"],"token_endpoint_auth_method":"none"}`)
	if w.Code != http.StatusInternalServerError || len(s.ids) != 1 {
		t.Fatalf("status = %d with %d clients written, want 500 with 1: %s", w.Code, len(s.ids), w.Body)
	}
	if _, err := st.GetClient(context.Background(), s.ids[0]); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("client after the rollback: err = %v, want ErrNotFound", err)
	}
}

func TestRegister_ResponseScopeIsTheStoredScope(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	w := postRegistration(context.Background(), Deps{Clients: st, RegistrationAccessTokens: st.RegistrationAccessTokens()},
		`{"redirect_uris":["https://rp.example.com/cb"],"token_endpoint_auth_method":"none","scope":"openid  profile openid"}`)
	var got struct {
		ClientID string `json:"client_id"`
		Scope    string `json:"scope"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusCreated {
		t.Fatalf("status = %d, %v: %s", w.Code, err, w.Body)
	}
	c, err := st.GetClient(context.Background(), got.ClientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if want := strings.Join(c.Scopes, " "); got.Scope != want {
		t.Errorf("scope = %q, want the stored %q", got.Scope, want)
	}
}

type eventNames []string

func (e *eventNames) Emit(_ context.Context, ev audit.Event) { *e = append(*e, ev.Name) }

// TestRegister_SectorFetchOverloadIsAServerError: the OP having no fetch
// capacity left says nothing about the client's metadata.
//
//nolint:paralleltest // holds every slot of the process-wide load gate.
func TestRegister_SectorFetchOverloadIsAServerError(t *testing.T) {
	gate := remotecache.SharedLoadGate(remotecache.DefaultMaxInflight)
	for range remotecache.DefaultMaxInflight {
		release, err := gate.Acquire(context.Background())
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		defer release()
	}
	st := inmem.New()
	var events eventNames
	w := postRegistration(context.Background(), Deps{
		Clients: st, RegistrationAccessTokens: st.RegistrationAccessTokens(), PairwiseEnabled: true, Audit: &events,
	}, `{"redirect_uris":["https://rp.example.com/cb"],"token_endpoint_auth_method":"none",`+
		`"subject_type":"pairwise","sector_identifier_uri":"https://rp.example.com/sector.json"}`)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "server_error") {
		t.Errorf("response = %d %s, want 500 server_error", w.Code, w.Body)
	}
	for _, name := range events {
		if name == auditDCRMetadataValidation {
			t.Errorf("%s emitted for a fetch the OP refused itself", name)
		}
	}
}
