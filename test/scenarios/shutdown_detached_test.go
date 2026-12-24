package scenarios_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// heldRevocations holds the revocation of a grant until release is closed.
type heldRevocations struct {
	store.GrantRevocationStore
	entered, release chan struct{}
}

func (s heldRevocations) RevokeGrant(ctx context.Context, t store.GrantTombstone) error {
	close(s.entered)
	<-s.release
	return s.GrantRevocationStore.RevokeGrant(ctx, t)
}

type heldRevocationStore struct {
	*inmem.Store
	held heldRevocations
}

func (s heldRevocationStore) GrantRevocations() store.GrantRevocationStore { return s.held }

// shutdownWithin calls shutdown with a deadline of its own.
func shutdownWithin(shutdown func(context.Context) error, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return shutdown(ctx)
}

// TestShutdown_WaitsForARevocationTheServerForgot replays a code for a client
// the HTTP server no longer waits for. The server reports that it is done while
// the revocation still uses the store; the Provider does not.
func TestShutdown_WaitsForARevocationTheServerForgot(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		wrap func(http.Handler) http.Handler
		// leaves has the client hang up instead of waiting for an answer.
		leaves bool
	}{
		"HTTP/2 client left": {func(h http.Handler) http.Handler { return h }, true},
		"timeout handler": {func(h http.Handler) http.Handler {
			return http.TimeoutHandler(h, 3*time.Second, "timeout")
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mem := inmem.New()
			held := heldRevocations{mem.GrantRevocations(), make(chan struct{}), make(chan struct{})}
			tk := testkit.NewProvider(t, testkit.WithOptions(op.WithStore(heldRevocationStore{mem, held}), op.WithUserStore(mem.Users())))
			tk.Store = mem
			scenariokit.SeedSubject(t, tk, scenariokit.DefaultSubject)
			client := tk.RegisterClient(t, testkit.ClientFixture{ID: "shutdown-rp", PublicClient: true})
			redirect := client.RedirectURIs[0]
			flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
				ClientID: client.ID, RedirectURI: redirect, Scope: "openid", PKCE: scenariokit.NewPKCEPair(""),
			})
			first := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
				Code: flow.Code, RedirectURI: redirect, Verifier: scenariokit.DefaultPKCEVerifier,
				Extra: url.Values{"client_id": {client.ID}},
			})
			if first.AccessToken == "" {
				t.Fatalf("first use of the code: %s", first.Raw)
			}

			done := make(chan struct{})
			inner := tc.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				tk.OP.ServeHTTP(w, r)
			}))
			srv := httptest.NewUnstartedServer(inner)
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()

			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			form := url.Values{
				"grant_type": {"authorization_code"}, "code": {flow.Code}, "redirect_uri": {redirect},
				"code_verifier": {scenariokit.DefaultPKCEVerifier}, "client_id": {client.ID},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/oidc/token", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			answered := make(chan struct{})
			go func() {
				defer close(answered)
				if resp, err := srv.Client().Do(req); err == nil {
					_ = resp.Body.Close()
				}
			}()
			select {
			case <-held.entered:
			case <-time.After(20 * time.Second):
				t.Fatal("the replay reached no revocation")
			}
			if tc.leaves {
				leave()
			}
			<-answered

			if err := shutdownWithin(srv.Config.Shutdown, 10*time.Second); err != nil {
				t.Fatalf("http.Server.Shutdown = %v; this case needs a server that no longer waits", err)
			}
			select {
			case <-done:
				t.Fatal("the handler ended; this case needs one that still runs")
			default:
			}
			if err := shutdownWithin(tk.OP.Shutdown, 100*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Shutdown with a revocation running = %v, want context.DeadlineExceeded", err)
			}
			other := testkit.NewProvider(t)
			if err := shutdownWithin(other.OP.Shutdown, 10*time.Second); err != nil {
				t.Errorf("Shutdown of another Provider = %v, want nil", err)
			}

			drained := make(chan error, 1)
			go func() { drained <- shutdownWithin(tk.OP.Shutdown, 20*time.Second) }()
			close(held.release)
			if err := <-drained; err != nil {
				t.Errorf("Shutdown after the revocation = %v, want nil", err)
			}
			<-done
		})
	}
}

// shutdownProbe is a subject generator that asks for a shutdown while a
// request it serves is running.
type shutdownProbe struct {
	shutdown func(context.Context) error
	asked    int
	err      error
}

func (p *shutdownProbe) Generate(_ context.Context, in op.SubjectGeneratorInput) (op.Subject, error) {
	if p.shutdown != nil {
		p.asked++
		p.err = errors.Join(p.err, shutdownWithin(p.shutdown, 100*time.Millisecond))
	}
	return op.Subject("pub-" + in.InternalUserID), nil
}

// TestShutdown_DoesNotWaitForALiveRefresh refreshes with an unused token. Once
// the token is known not to be a replay the request is an ordinary one, which
// the server waits for and the Provider does not.
func TestShutdown_DoesNotWaitForALiveRefresh(t *testing.T) {
	t.Parallel()
	probe := &shutdownProbe{}
	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithSubjectGenerator(probe)))
	scenariokit.SeedSubject(t, tk, scenariokit.DefaultSubject)
	client := tk.RegisterClient(t, testkit.ClientFixture{
		ID: "live-refresh-rp", PublicClient: true,
		GrantTypes: []string{"authorization_code", "refresh_token"}, Scopes: []string{"openid", "offline_access"},
	})
	redirect := client.RedirectURIs[0]
	flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: client.ID, RedirectURI: redirect, Scope: "openid offline_access", PKCE: scenariokit.NewPKCEPair(""),
		Extra: url.Values{"prompt": {"consent"}},
	})
	first := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: redirect, Verifier: scenariokit.DefaultPKCEVerifier,
		Extra: url.Values{"client_id": {client.ID}},
	})
	probe.shutdown = tk.OP.Shutdown
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tk.Issuer+"/oidc/token", strings.NewReader(url.Values{
		"grant_type": {"refresh_token"}, "client_id": {client.ID}, "refresh_token": {first.RefreshToken},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	tk.OP.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh: status %d %s", rec.Code, rec.Body)
	}
	if probe.asked == 0 {
		t.Fatal("the subject generator was not called during the refresh")
	}
	if probe.err != nil {
		t.Errorf("Shutdown during an ordinary refresh = %v, want nil", probe.err)
	}
}
