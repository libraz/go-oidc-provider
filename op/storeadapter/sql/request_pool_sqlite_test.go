package oidcsql_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	databasesql "database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const (
	poolRedirect = "https://rp.example/cb"
	poolVerifier = "pool-verifier-pool-verifier-pool-verifier-pool"
	poolACR      = "urn:example:pool"
)

// poolNeighbour stands for everything a request calls that may use the same
// database. Each call takes a connection of the pool, and fails the test when
// the request keeps the last one from it.
type poolNeighbour struct {
	t  *testing.T
	db *databasesql.DB

	mu     sync.Mutex
	asked  map[string]int
	events []string
	// onEvent is called with each audit event before the request goes on.
	onEvent func(name string)
}

func (n *poolNeighbour) ask(who string) {
	ctx, cancel := context.WithTimeout(context.Background(), hungAfter)
	defer cancel()
	var one int
	err := n.db.QueryRowContext(ctx, "SELECT 1").Scan(&one)
	// Only the wait for a connection runs into the limit. A locked database is
	// an answer that a connection of the call's own got.
	if errors.Is(err, context.DeadlineExceeded) {
		n.t.Errorf("%s was called while the request held the only connection: %v", who, err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.asked[who]++
}

func (n *poolNeighbour) count(who string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.asked[who]
}

func (n *poolNeighbour) takeEvents() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	events := n.events
	n.events = nil
	return events
}

// Generate implements [op.SubjectGenerator].
func (n *poolNeighbour) Generate(_ context.Context, in op.SubjectGeneratorInput) (op.Subject, error) {
	n.ask("subject generator")
	return op.Subject("pub-" + in.InternalUserID), nil
}

type poolACRPolicy struct{ *poolNeighbour }

func (p poolACRPolicy) Resolve(context.Context, op.LoginContext, op.AAL) (string, []string, bool) {
	p.ask("ACR policy")
	return poolACR, nil, true
}

func (p poolACRPolicy) Satisfies(_ context.Context, requested string, _ op.AAL, _ []op.StepKind) bool {
	p.ask("ACR policy")
	return requested == poolACR
}

// poolAudit is the handler behind the audit logger.
type poolAudit struct{ *poolNeighbour }

func (h poolAudit) Enabled(context.Context, slog.Level) bool { return true }
func (h poolAudit) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h poolAudit) WithGroup(string) slog.Handler            { return h }

// Handle loses a record whose context has ended, as a handler that writes to
// a database does.
func (h poolAudit) Handle(ctx context.Context, r slog.Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	h.ask("audit handler")
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "event" {
			h.mu.Lock()
			h.events = append(h.events, a.Value.String())
			h.mu.Unlock()
			if h.onEvent != nil {
				h.onEvent(a.Value.String())
			}
		}
		return true
	})
	return nil
}

// poolFixture is a Provider with every store, the user store included, on one
// SQLite pool.
type poolFixture struct {
	t         *testing.T
	db        *databasesql.DB
	store     *oidcsql.Store
	prov      *testkit.Provider
	neighbour *poolNeighbour
	browser   *http.Client
}

func newPoolFixture(t *testing.T, db *databasesql.DB, opts ...op.Option) *poolFixture {
	t.Helper()
	s, err := oidcsql.New(db, oidcsql.SQLite())
	if err != nil {
		t.Fatalf("oidcsql.New: %v", err)
	}
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	f := &poolFixture{t: t, db: db, store: s, neighbour: &poolNeighbour{t: t, db: db, asked: map[string]int{}}}
	seedContractUser(s)(t, &store.User{Subject: "alice", Claims: map[string]any{}}, "alice", []byte("x"))
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.neighbour.ask("client key host")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(encryptionJWKS(t))
	}))
	t.Cleanup(keys.Close)
	for _, client := range []store.Client{
		{ID: "plain"},
		{ID: "encrypted", IDTokenEncryptedResponseAlg: "RSA-OAEP-256", IDTokenEncryptedResponseEnc: "A256GCM", JWKsURI: keys.URL + "/jwks"}, //nolint:gosec // alg names, no credential
	} {
		client.PublicClient, client.TokenEndpointAuthMethod = true, "none"
		client.RedirectURIs, client.ResponseTypes = []string{poolRedirect}, []string{"code"}
		client.GrantTypes = []string{"authorization_code", "refresh_token"}
		client.Scopes = []string{"openid", "offline_access"}
		if err := s.RegisterClient(t.Context(), &client); err != nil {
			t.Fatalf("RegisterClient: %v", err)
		}
	}
	f.prov = testkit.NewProvider(t, testkit.WithOptions(append([]op.Option{
		op.WithStore(s), op.WithUserStore(s.Users()),
		op.WithSubjectGenerator(f.neighbour),
		op.WithACRPolicy(poolACRPolicy{f.neighbour}),
		op.WithAllowPrivateNetwork(op.OutboundJWKS),
		op.WithAuditLogger(slog.New(poolAudit{f.neighbour})),
	}, opts...)...))
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	f.browser = f.prov.HTTPClient(jar)
	f.browser.Timeout = 2 * hungAfter // longer than a neighbour waits
	return f
}

// moveKeys gives client a jwks_uri the OP has not fetched yet.
func (f *poolFixture) moveKeys(id string) {
	f.t.Helper()
	client, err := f.store.Clients().GetClient(f.t.Context(), id)
	if err != nil {
		f.t.Fatalf("Clients.Find: %v", err)
	}
	client.JWKsURI += "/moved"
	if err := f.store.UpdateClient(f.t.Context(), client); err != nil {
		f.t.Fatalf("UpdateClient: %v", err)
	}
}

// encryptionJWKS is the key set of a client that asks for encrypted ID Tokens.
func encryptionJWKS(t *testing.T) []byte {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Errorf("GenerateKey: %v", err)
		return nil
	}
	raw, err := json.Marshal(map[string]any{"keys": []any{map[string]any{
		"kty": "RSA", "use": "enc", "kid": "enc-1", "alg": "RSA-OAEP-256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	if err != nil {
		t.Errorf("Marshal: %v", err)
	}
	return raw
}

// poolAnswer is a response read to its end.
type poolAnswer struct {
	status  int
	next    *url.URL // of a redirect
	cookies []*http.Cookie
	body    []byte
}

func (f *poolFixture) do(method, target, body string, header map[string]string) poolAnswer {
	f.t.Helper()
	req, err := http.NewRequestWithContext(f.t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		f.t.Fatalf("NewRequest: %v", err)
	}
	for name, value := range header {
		req.Header.Set(name, value)
	}
	resp, err := f.browser.Do(req)
	if err != nil {
		f.t.Fatalf("%s %s: %v (pool %+v)", method, req.URL.Path, err, f.db.Stats())
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		f.t.Fatalf("read %s: %v", req.URL.Path, err)
	}
	next, err := resp.Location()
	if err != nil && !errors.Is(err, http.ErrNoLocation) {
		f.t.Fatalf("Location of %s: %v", req.URL.Path, err)
	}
	return poolAnswer{status: resp.StatusCode, next: next, cookies: resp.Cookies(), body: raw}
}

// authorize runs the browser to the callback and returns the code. silent
// asks for a code without any screen.
func (f *poolFixture) authorize(client string, silent bool) string {
	f.t.Helper()
	sum := sha256.Sum256([]byte(poolVerifier))
	query := url.Values{
		"client_id": {client}, "redirect_uri": {poolRedirect}, "response_type": {"code"}, "state": {"state-1234567890"},
		"nonce": {"nonce-1234567890"}, "scope": {"openid offline_access"}, "prompt": {"consent"}, "acr_values": {poolACR},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	if silent {
		query.Set("prompt", "none")
		query.Set("scope", "openid")
	}
	resp := f.do(http.MethodGet, f.prov.Server.URL+"/oidc/auth?"+query.Encode(), "", nil)
	at, csrf := "", ""
	for range 6 {
		for _, c := range resp.cookies {
			if c.Name == "__Host-oidc_csrf" {
				csrf = c.Value
			}
		}
		if next := resp.next; next != nil {
			if strings.HasPrefix(next.String(), poolRedirect) {
				if code := next.Query().Get("code"); code != "" {
					return code
				}
				f.t.Fatalf("callback without a code: %s", next)
			}
			at = f.prov.Server.URL + next.Path
			resp = f.do(http.MethodGet, at, "", nil)
			continue
		}
		var step struct {
			Type     string `json:"type"`
			StateRef string `json:"state_ref"`
		}
		if err := json.Unmarshal(resp.body, &step); err != nil || step.StateRef == "" {
			f.t.Fatalf("status %d at %s is no prompt: %v", resp.status, at, err)
		}
		values := map[string]string{testkit.SubjectFieldName: "alice"}
		if strings.HasPrefix(step.Type, "consent") {
			values = map[string]string{"approved_scopes": "openid offline_access"}
		}
		body, err := json.Marshal(map[string]any{"state_ref": step.StateRef, "values": values})
		if err != nil {
			f.t.Fatalf("Marshal: %v", err)
		}
		resp = f.do(http.MethodPost, at, string(body), map[string]string{
			"Content-Type": "application/json", "Origin": f.prov.Issuer, "X-CSRF-Token": csrf,
		})
	}
	f.t.Fatal("the interaction did not end")
	return ""
}

func codeRequest(client, code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code},
		"redirect_uri": {poolRedirect}, "code_verifier": {poolVerifier},
	}
}

func refreshRequest(client, token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {token}}
}

// token posts form and returns the answer, which must have the given status.
func (f *poolFixture) token(form url.Values, want int) map[string]any {
	f.t.Helper()
	resp := f.do(http.MethodPost, f.prov.Server.URL+"/oidc/token", form.Encode(),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	out := map[string]any{}
	if err := json.Unmarshal(resp.body, &out); err != nil {
		f.t.Fatalf("decode token response: %v", err)
	}
	if resp.status != want {
		f.t.Fatalf("%s: status = %d %v, want %d", form.Get("grant_type"), resp.status, out["error"], want)
	}
	return out
}

func text(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// TestSQLite_RequestsNeedOneConnection runs every request that opens a
// transaction on a pool of one connection. The user store shares the pool, and
// the subject generator, the ACR policy, the audit handler and the client's
// key host each ask it for a connection. A request that calls one of them
// inside its transaction never ends, or fails the test through the neighbour.
func TestSQLite_RequestsNeedOneConnection(t *testing.T) {
	t.Parallel()
	for _, client := range []string{"plain", "encrypted"} {
		t.Run(client, func(t *testing.T) {
			t.Parallel()
			f := newPoolFixture(t, openPoolDB(t))
			f.db.SetMaxOpenConns(1)

			first := f.token(codeRequest(client, f.authorize(client, false)), http.StatusOK)
			if silent := f.token(codeRequest(client, f.authorize(client, true)), http.StatusOK); silent["id_token"] == nil {
				t.Error("the silent authorization led to no id_token")
			}
			if client == "encrypted" {
				f.moveKeys(client)
			}
			keysBefore := f.neighbour.count("client key host")
			f.neighbour.takeEvents()
			used := refreshRequest(client, text(first, "refresh_token"))
			second := f.token(used, http.StatusOK)
			if got, want := f.neighbour.takeEvents(), []string{"token.refreshed"}; !slices.Equal(got, want) {
				t.Errorf("events of a refresh = %v, want %v", got, want)
			}
			if parts := strings.Count(text(second, "id_token"), "."); parts != map[string]int{"plain": 2, "encrypted": 4}[client] {
				t.Errorf("id_token of a refresh has %d separators", parts)
			}
			if client == "encrypted" && f.neighbour.count("client key host") == keysBefore {
				t.Error("the refresh did not fetch the client's keys, so it shows nothing about when it does")
			}
			if again := f.token(used, http.StatusOK); text(again, "refresh_token") != text(second, "refresh_token") {
				t.Error("a retry inside the grace period returned another refresh token")
			}
			f.token(refreshRequest(client, text(second, "refresh_token")), http.StatusOK)
			for _, who := range []string{"subject generator", "ACR policy", "audit handler"} {
				if f.neighbour.count(who) == 0 {
					t.Errorf("the %s was never called", who)
				}
			}
		})
	}
}

// TestSQLite_ReplayNeedsOneConnection reuses a refresh token with no grace
// period, which revokes the chain.
func TestSQLite_ReplayNeedsOneConnection(t *testing.T) {
	t.Parallel()
	f := newPoolFixture(t, openPoolDB(t), op.WithRefreshGracePeriod(0))
	f.db.SetMaxOpenConns(1)
	first := f.token(codeRequest("plain", f.authorize("plain", false)), http.StatusOK)
	used := refreshRequest("plain", text(first, "refresh_token"))
	second := f.token(used, http.StatusOK)
	f.neighbour.takeEvents()
	f.token(used, http.StatusBadRequest)
	if got := f.neighbour.takeEvents(); !slices.Contains(got, "refresh.replay_detected") {
		t.Errorf("events of a replay = %v, want refresh.replay_detected among them", got)
	}
	f.token(refreshRequest("plain", text(second, "refresh_token")), http.StatusBadRequest)
}

// openPoolDB opens a SQLite file.
func openPoolDB(t *testing.T) *databasesql.DB {
	t.Helper()
	db, err := databasesql.Open("sqlite", "file:"+t.TempDir()+"/oidc.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(60000)")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
