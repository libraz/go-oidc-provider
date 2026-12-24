//go:build testcontainers

package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const (
	loginsRedirect = "https://rp.testkit.invalid/callback"

	// rivalWrites is how many grant writes in a row meet a rival transaction.
	rivalWrites = 5
)

// loginProvider serves the client "rp" from st, with the users of s.
func loginProvider(t *testing.T, st store.Store, s *oidcsql.Store) *testkit.Provider {
	t.Helper()
	return testkit.NewProvider(t, testkit.WithOptions(
		op.WithStore(st), op.WithUserStore(s.Users()),
		op.WithLoginFlow(op.LoginFlow{Primary: op.ExternalStep{
			Authenticator: testkit.SubjectAuthenticator{}, KindLabel: "testkit.subject",
		}}),
		op.WithStaticClients(op.PublicClient{
			ID: "rp", RedirectURIs: []string{loginsRedirect}, Scopes: []string{"openid"},
			GrantTypes: []string{"authorization_code"},
		}),
	))
}

// rivalStore has a rival transaction get in the way of the first rivalWrites
// grant writes, each time just before the write.
type rivalStore struct {
	*oidcsql.Store
	rival     func(ctx context.Context, n int32)
	writes    atomic.Int32
	conflicts atomic.Int32
}

func (s *rivalStore) BeginTx(ctx context.Context) (store.Tx, error) {
	tx, err := s.Store.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	return rivalTx{tx, s}, nil
}

type rivalTx struct {
	store.Tx
	s *rivalStore
}

func (t rivalTx) Grants() store.GrantStore { return rivalGrants{t.Tx.Grants(), t.s} }

type rivalGrants struct {
	store.GrantStore
	s *rivalStore
}

func (g rivalGrants) Save(ctx context.Context, rec *store.Grant) error {
	if n := g.s.writes.Add(1); n <= rivalWrites {
		g.s.rival(ctx, n)
	}
	err := g.GrantStore.Save(ctx, rec)
	if errors.Is(err, store.ErrConflict) {
		g.s.conflicts.Add(1)
	}
	return err
}

// lockRival looks for a grant that is not there and then writes it, as the
// login it meets does. Where such a look locks the gap, each of the two then
// waits for the other, and the engine ends the one that has written less.
//
// It ends as soon as it has written, as a login does. Kept open until the
// login has written, it would hold the gap below its grant for as long as the
// login waits for that gap.
func lockRival(t *testing.T, s *oidcsql.Store) func(context.Context, int32) {
	return func(ctx context.Context, n int32) {
		tx, err := s.BeginTx(ctx)
		if err != nil {
			t.Errorf("rival: %v", err)
			return
		}
		id := fmt.Sprintf("rival-%d", n)
		for i := range 10 {
			if err := tx.AuthorizationCodes().Save(ctx, &store.AuthorizationCode{
				ID: fmt.Sprintf("%s-%d", id, i), ClientID: "rp", Subject: id, ExpiresAt: time.Now().Add(time.Hour),
			}); err != nil {
				t.Errorf("rival: %v", err)
			}
		}
		if _, err := tx.Grants().FindBySubjectClient(ctx, id, "rp"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("rival: FindBySubjectClient = %v, want ErrNotFound", err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			defer func() { _ = tx.Rollback() }()
			_ = tx.Grants().Save(ctx, &store.Grant{ID: id, Subject: id, ClientID: "rp", Scope: []string{"openid"}})
		})
		// The login does not wait for the rival, which may need its commit.
		t.Cleanup(wg.Wait)
	}
}

// writeRival commits a write on a connection of its own, so the transaction it
// meets holds an outdated snapshot. It does not wait long for the write lock,
// which that transaction may hold already.
func writeRival(t *testing.T, db *databasesql.DB) func(context.Context, int32) {
	t.Helper()
	var file string
	if err := db.QueryRowContext(t.Context(), "SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&file); err != nil {
		t.Fatalf("database file: %v", err)
	}
	other, err := databasesql.Open("sqlite", "file:"+file+"?_pragma=busy_timeout(50)")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = other.Close() })
	if _, err := other.ExecContext(t.Context(), "CREATE TABLE rival (n INTEGER)"); err != nil {
		t.Fatalf("rival: %v", err)
	}
	return func(ctx context.Context, n int32) {
		_, _ = other.ExecContext(ctx, "INSERT INTO rival (n) VALUES (?)", n)
	}
}

// runCollidingLogin signs a user in while the transaction of another one is in
// the way of the grant write. The write succeeds the first time: only logins of
// the same user may make each other start over.
func runCollidingLogin(t *testing.T, s *oidcsql.Store, rival func(context.Context, int32)) {
	t.Helper()
	st := &rivalStore{Store: s, rival: rival}
	prov := loginProvider(t, st, s)
	seedContractUser(s)(t, &store.User{Subject: "alice", Claims: map[string]any{}}, "alice", []byte("x"))
	if got := firstLogin(t, prov, newJar(t), "alice", func() {}); got != "code" {
		t.Errorf("the login ended with %s, want a code", got)
	}
	if st.writes.Load() != 1 || st.conflicts.Load() != 0 {
		t.Errorf("%d grant writes, %d in conflict, want 1 and 0", st.writes.Load(), st.conflicts.Load())
	}
}

func TestSQLite_CollidingLogin(t *testing.T) {
	t.Parallel()
	db := openSQLite(t)
	s := migratedStore(t, db, oidcsql.SQLite())
	runCollidingLogin(t, s, writeRival(t, db))
}

func TestPostgres_CollidingLogin(t *testing.T) {
	t.Parallel()
	s := migratedStore(t, newPostgresDBFactory(t)(t), oidcsql.Postgres())
	runCollidingLogin(t, s, lockRival(t, s))
}

func TestMySQL_CollidingLogin(t *testing.T) {
	t.Parallel()
	s := migratedStore(t, newMySQLDBFactory(t, false)(t), oidcsql.MySQL())
	runCollidingLogin(t, s, lockRival(t, s))
}

func newJar(t *testing.T) http.CookieJar {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	return jar
}

// authorizeURL is the authorization request of "rp", with prompt if not empty.
func authorizeURL(prov *testkit.Provider, prompt string) string {
	q := url.Values{
		"client_id": {"rp"}, "response_type": {"code"}, "redirect_uri": {loginsRedirect}, "scope": {"openid"},
		"state": {"s"}, "code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
	}
	if prompt != "" {
		q.Set("prompt", prompt)
	}
	return prov.Server.URL + "/oidc/auth?" + q.Encode()
}

// firstLogin runs the code flow for subject and returns "code", or what came in
// its place. jar holds the cookies of the browser, and meet is called before the
// answer that completes the login.
func firstLogin(t *testing.T, prov *testkit.Provider, jar http.CookieJar, subject string, meet func()) string {
	t.Helper()
	var once sync.Once
	defer once.Do(meet) // a login that failed early must not hold up the others
	browser := prov.HTTPClient(jar)
	do := func(method, target, body string, header map[string]string) (loginAnswer, error) {
		req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
		if err != nil {
			return loginAnswer{}, err
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := browser.Do(req)
		if err != nil {
			return loginAnswer{}, err
		}
		defer resp.Body.Close()
		a := loginAnswer{status: resp.StatusCode}
		a.location, _ = resp.Location()
		_ = json.NewDecoder(resp.Body).Decode(&a.step)
		return a, nil
	}

	got, err := do(http.MethodGet, authorizeURL(prov, ""), "", nil)
	if err != nil {
		return err.Error()
	}
	if got.location == nil || !strings.HasPrefix(got.location.Path, "/oidc/interaction/") {
		return fmt.Sprintf("authorize: %d to %v", got.status, got.location)
	}
	page := prov.Server.URL + got.location.Path
	got, err = do(http.MethodGet, page, "", nil)
	for range 4 {
		if err != nil {
			return err.Error()
		}
		if got.status >= http.StatusBadRequest {
			break
		}
		if got.location != nil {
			if got.location.Query().Get("code") == "" {
				return "redirect to " + got.location.String()
			}
			return "code"
		}
		values := map[string]any{testkit.SubjectFieldName: subject}
		if got.step["type"] == "consent.scope" {
			values = map[string]any{"approved_scopes": "openid"}
			once.Do(meet)
		}
		body, err2 := json.Marshal(map[string]any{"state_ref": got.step["state_ref"], "values": values})
		if err2 != nil {
			return err2.Error()
		}
		got, err = do(http.MethodPost, page, string(body), map[string]string{
			"Content-Type": "application/json", "Origin": prov.Issuer, "X-CSRF-Token": csrfCookie(jar, page),
		})
	}
	return fmt.Sprintf("%d %v", got.status, got.step)
}

// loginAnswer is what the OP answered to one step of a login.
type loginAnswer struct {
	status   int
	location *url.URL
	step     map[string]any
}

func csrfCookie(jar http.CookieJar, page string) string {
	u, err := url.Parse(page)
	if err != nil {
		return ""
	}
	for _, c := range jar.Cookies(u) {
		if c.Name == "__Host-oidc_csrf" {
			return c.Value
		}
	}
	return ""
}
