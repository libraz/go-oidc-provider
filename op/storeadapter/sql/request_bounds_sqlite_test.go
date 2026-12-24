package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libraz/go-oidc-provider/op"
)

const (
	// lookupLimit is what a search for a replay may take once its caller left.
	lookupLimit = 5 * time.Second
	// teardownLimit is what the revocation after a replay may take.
	teardownLimit = 30 * time.Second
)

// onTestClock runs requests in a bubble whose clock moves only while every
// goroutine of theirs waits for it: a limit is met to the nanosecond, however
// slow the host is. The clock starts at the real time, when the fixture issued
// the credentials.
func onTestClock(t *testing.T, requests func()) (took time.Duration) {
	t.Helper()
	now := time.Now()
	synctest.Test(t, func(*testing.T) {
		time.Sleep(time.Until(now))
		start := time.Now()
		requests()
		took = time.Since(start)
	})
	return took
}

// slowConnector opens SQLite connections whose statements wait as delay says,
// or until their context ends. It counts nothing and answers nothing itself.
type slowConnector struct {
	dsn    string
	driver driver.Driver

	mu    sync.Mutex
	delay func(query string) time.Duration
}

func (c *slowConnector) set(delay func(string) time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delay = delay
}

func (c *slowConnector) wait(ctx context.Context, query string) error {
	c.mu.Lock()
	delay := c.delay
	c.mu.Unlock()
	if delay == nil {
		return ctx.Err()
	}
	timer := time.NewTimer(delay(query))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *slowConnector) Driver() driver.Driver { return c.driver }

func (c *slowConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.driver.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return slowConn{conn.(sqliteConn), c}, nil
}

// sqliteConn is what the wrapped driver implements and database/sql uses.
type sqliteConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
}

type slowConn struct {
	sqliteConn

	slow *slowConnector
}

func (c slowConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.slow.wait(ctx, query); err != nil {
		return nil, err
	}
	return c.sqliteConn.QueryContext(ctx, query, args)
}

func (c slowConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := c.slow.wait(ctx, query); err != nil {
		return nil, err
	}
	return c.sqliteConn.ExecContext(ctx, query, args)
}

// newSlowFixture is [newPoolFixture] on a database the test can slow down. The
// neighbours use another one, so only the request's own calls are measured.
func newSlowFixture(t *testing.T) (*poolFixture, *slowConnector) {
	t.Helper()
	plain := openPoolDB(t)
	slow := &slowConnector{
		driver: plain.Driver(),
		dsn:    "file:" + t.TempDir() + "/slow.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(60000)",
	}
	db := databasesql.OpenDB(slow)
	t.Cleanup(func() { _ = db.Close() })
	f := newPoolFixture(t, db, op.WithRefreshGracePeriod(0))
	f.neighbour.db = plain
	return f, slow
}

// hangOn delays every statement for longer than any limit, except the lookup of
// the client: that one runs before the credential is read and ends with the caller.
func hangOn(query string) time.Duration {
	if strings.Contains(query, "oidc_clients") {
		return 0
	}
	return time.Hour
}

// presentation returns a token request of the given kind.
func (f *poolFixture) presentation(kind string) url.Values {
	f.t.Helper()
	switch kind {
	case "unknown code":
		return codeRequest("plain", "unknown")
	case "unknown refresh token":
		return refreshRequest("plain", "unknown")
	}
	code := codeRequest("plain", f.authorize("plain", false))
	if kind == "live code" {
		return code
	}
	first := f.token(code, http.StatusOK)
	if kind == "replayed code" {
		return code
	}
	used := refreshRequest("plain", text(first, "refresh_token"))
	if kind == "live refresh token" {
		return used
	}
	f.token(used, http.StatusOK)
	return used
}

// serve runs form through the handler for a caller that leaves after stay, and
// returns the status once the handler has returned.
func (f *poolFixture) serve(form url.Values, stay time.Duration) int {
	ctx, cancel := context.WithTimeout(f.t.Context(), stay)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, f.prov.Issuer+"/oidc/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	f.prov.OP.ServeHTTP(rec, req)
	return rec.Code
}

// TestSQLite_AbandonedRequestFreesItsConnection sends each kind of token
// request to a database that does not answer, for a caller that leaves after a
// second. Anyone can send these, so the request may keep a connection for the
// limit of one lookup and no longer.
func TestSQLite_AbandonedRequestFreesItsConnection(t *testing.T) {
	t.Parallel()
	const stay = time.Second
	for _, kind := range []string{
		"unknown code", "live code", "replayed code",
		"unknown refresh token", "live refresh token", "replayed refresh token",
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f, slow := newSlowFixture(t)
			form := f.presentation(kind)
			slow.set(hangOn)
			took := onTestClock(t, func() { f.serve(form, stay) })
			if limit := stay + lookupLimit; took > limit {
				t.Errorf("the request ended after %s, want at most %s", took, limit)
			}
			if inUse := f.db.Stats().InUse; inUse != 0 {
				t.Errorf("%d connections in use after the request", inUse)
			}
		})
	}
}

// TestSQLite_WaitingCallerIsServed redeems on a database whose first read of
// the credential takes longer than the limit for a caller that left.
func TestSQLite_WaitingCallerIsServed(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"live code", "live refresh token"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f, slow := newSlowFixture(t)
			form := f.presentation(kind)
			var once sync.Once
			slow.set(func(query string) (delay time.Duration) {
				if hangOn(query) != 0 {
					once.Do(func() { delay = lookupLimit + 2*time.Second })
				}
				return delay
			})
			var status int
			took := onTestClock(t, func() { status = f.serve(form, time.Minute) })
			if status != http.StatusOK || took < lookupLimit {
				t.Errorf("status = %d after %s, want 200 after more than %s", status, took, lookupLimit)
			}
		})
	}
}

// TestSQLite_TeardownHasOneLimit replays a credential on a database that stops
// answering once the replay is known. The revocation ends at its limit, and the
// record that it failed still reaches the audit handler.
func TestSQLite_TeardownHasOneLimit(t *testing.T) {
	t.Parallel()
	for kind, want := range map[string][2]string{
		"replayed code":          {"code.replay_detected", "token.revoke_failed"},
		"replayed refresh token": {"refresh.replay_detected", "refresh.chain_revoke_failed"},
	} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f, slow := newSlowFixture(t)
			form := f.presentation(kind)
			f.neighbour.takeEvents()
			f.neighbour.onEvent = func(name string) {
				if name == want[0] {
					slow.set(hangOn)
				}
			}
			var status int
			took := onTestClock(t, func() { status = f.serve(form, time.Second) })
			if limit := teardownLimit; took > limit {
				t.Errorf("the request ended after %s, want at most %s", took, limit)
			}
			if status != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", status)
			}
			if got := f.neighbour.takeEvents(); !slices.Contains(got, want[1]) {
				t.Errorf("events = %v, want %s among them", got, want[1])
			}
			if inUse := f.db.Stats().InUse; inUse != 0 {
				t.Errorf("%d connections in use after the request", inUse)
			}
		})
	}
}

// TestSQLite_AbandonedRequestsDoNotStackUp sends more requests than the pool has
// connections, all for callers that leave. The limit of a lookup includes the
// wait for a connection, so the last request ends with the first.
func TestSQLite_AbandonedRequestsDoNotStackUp(t *testing.T) {
	t.Parallel()
	const stay = 500 * time.Millisecond
	for _, kind := range []string{"unknown code", "unknown refresh token", "replayed refresh token"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f, slow := newSlowFixture(t)
			form := f.presentation(kind)
			f.db.SetMaxOpenConns(4)
			slow.set(hangOn)
			took := onTestClock(t, func() {
				var requests sync.WaitGroup
				for range 12 {
					requests.Go(func() { f.serve(form, stay) })
				}
				requests.Wait()
			})
			if limit := stay + lookupLimit; took > limit {
				t.Errorf("the requests ended after %s, want at most %s", took, limit)
			}
		})
	}
}
