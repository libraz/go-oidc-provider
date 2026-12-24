//go:build testcontainers

package oidcsql_test

import (
	databasesql "database/sql"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const loginsAtOnce = 16

// runLoginsAtOnce signs users who have no grant yet in at the same moment, and
// then has the browser of each ask for another code with prompt=none, again at
// the same moment. Then one new user signs in as many times at once, which some
// engines answer with a conflict that the OP has to run again. Every one gets a
// code, and the one user ends up with one grant.
func runLoginsAtOnce(t *testing.T, db *databasesql.DB, dialect oidcsql.Dialect) {
	t.Helper()
	s := migratedStore(t, db, dialect)
	prov := loginProvider(t, s, s)
	for round := range 5 {
		subjects, jars := make([]string, loginsAtOnce), make([]http.CookieJar, loginsAtOnce)
		for i := range subjects {
			subjects[i], jars[i] = fmt.Sprintf("user-%d-%d", round, i), newJar(t)
			seedContractUser(s)(t, &store.User{Subject: subjects[i], Claims: map[string]any{}}, subjects[i], []byte("x"))
		}
		atOnce(t, fmt.Sprintf("round %d, first login", round), func(i int, meet func()) string {
			return firstLogin(t, prov, jars[i], subjects[i], meet)
		})
		atOnce(t, fmt.Sprintf("round %d, silent authorization", round), func(i int, meet func()) string {
			return silentLogin(t, prov, jars[i], meet)
		})

		one := fmt.Sprintf("one-user-%d", round)
		seedContractUser(s)(t, &store.User{Subject: one, Claims: map[string]any{}}, one, []byte("x"))
		atOnce(t, fmt.Sprintf("round %d, login of one user", round), func(_ int, meet func()) string {
			return firstLogin(t, prov, newJar(t), one, meet)
		})
		if grants, err := s.Grants().ListBySubject(t.Context(), one); err != nil || len(grants) != 1 {
			t.Errorf("round %d: %d grants of one user and client (%v), want 1", round, len(grants), err)
		}
	}
}

// atOnce runs act loginsAtOnce times; the calls wait for each other in meet.
func atOnce(t *testing.T, what string, act func(i int, meet func()) string) {
	t.Helper()
	answers := make([]string, loginsAtOnce)
	var ready, wg sync.WaitGroup
	ready.Add(loginsAtOnce)
	for i := range answers {
		wg.Go(func() { answers[i] = act(i, func() { ready.Done(); ready.Wait() }) })
	}
	wg.Wait()
	for i, got := range answers {
		if got != "code" {
			t.Errorf("%s %d: %s, want a code", what, i, got)
		}
	}
}

// silentLogin asks for a code with prompt=none in the browser that holds jar
// and returns "code", or what came in its place.
func silentLogin(t *testing.T, prov *testkit.Provider, jar http.CookieJar, meet func()) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, authorizeURL(prov, "none"), nil)
	meet()
	if err != nil {
		return err.Error()
	}
	resp, err := prov.HTTPClient(jar).Do(req)
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close()
	loc, err := resp.Location()
	if err != nil || loc.Query().Get("code") == "" {
		return fmt.Sprintf("%s to %v", resp.Status, loc)
	}
	return "code"
}

func TestSQLite_LoginsAtOnce(t *testing.T) {
	t.Parallel()
	runLoginsAtOnce(t, openSQLite(t), oidcsql.SQLite())
}

func TestPostgres_LoginsAtOnce(t *testing.T) {
	t.Parallel()
	runLoginsAtOnce(t, newPostgresDBFactory(t)(t), oidcsql.Postgres())
}

func TestMySQL_LoginsAtOnce(t *testing.T) {
	t.Parallel()
	runLoginsAtOnce(t, newMySQLDBFactory(t, false)(t), oidcsql.MySQL())
}
