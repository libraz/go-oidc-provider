//go:build testcontainers

package oidcsql_test

import (
	"context"
	databasesql "database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	oidcsql "github.com/libraz/go-oidc-provider/op/storeadapter/sql"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const refreshPoolSecret = "refresh-pool-secret-refresh-pool"

// meetingUsers holds the nth user read of each refresh until as many refreshes
// as the pool has connections have come to their nth. A refresh that keeps a
// connection while it reads the user then finds the pool empty.
type meetingUsers struct {
	store.UserStore
	size  int
	mu    sync.Mutex
	reads map[string]int
	meets []*userMeeting
}

type userMeeting struct {
	come int
	met  chan struct{}
}

func newMeetingUsers(inner store.UserStore, size int) *meetingUsers {
	return &meetingUsers{UserStore: inner, size: size, reads: map[string]int{}}
}

func (u *meetingUsers) FindBySubject(ctx context.Context, subject string) (*store.User, error) {
	select {
	case <-u.come(subject):
	case <-time.After(2 * time.Second): // fewer requests came than expected
	case <-ctx.Done():
	}
	return u.UserStore.FindBySubject(ctx, subject)
}

func (u *meetingUsers) come(subject string) <-chan struct{} {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := u.reads[subject]
	u.reads[subject]++
	if n == len(u.meets) {
		u.meets = append(u.meets, &userMeeting{met: make(chan struct{})})
	}
	m := u.meets[n]
	if m.come++; m.come == u.size {
		close(m.met)
	}
	return m.met
}

// runRefreshOnASmallPool refreshes one token more than the pool has
// connections, for distinct users at once, with the user store on the same
// pool. A refresh that needed a second connection while it holds its
// transaction would block with all the others and never answer.
func runRefreshOnASmallPool(t *testing.T, openDB func(*testing.T) *databasesql.DB, dialect oidcsql.Dialect) {
	t.Helper()
	for _, size := range []int{2, 4} {
		t.Run(fmt.Sprintf("%d connections", size), func(t *testing.T) {
			t.Parallel()

			clock := &fixedClock{now: contract.Reference}
			db := openDB(t)
			s, err := oidcsql.New(db, dialect, oidcsql.WithClock(clock))
			if err != nil {
				t.Fatalf("oidcsql.New: %v", err)
			}
			if err := s.Migrate(t.Context()); err != nil {
				t.Fatalf("Migrate: %v", err)
			}
			prov := testkit.NewProvider(t, testkit.WithClock(clock), testkit.WithOptions(
				op.WithStore(s), op.WithUserStore(newMeetingUsers(s.Users(), size)),
				op.WithStaticClients(op.ConfidentialClient{
					ID: "rp", Secret: refreshPoolSecret, AuthMethod: op.AuthClientSecretBasic,
					RedirectURIs: []string{"https://rp.testkit.invalid/callback"},
					Scopes:       []string{"openid", "offline_access"},
					GrantTypes:   []string{"authorization_code", "refresh_token"},
				}),
			))
			for i := range size + 1 {
				seedRefresh(t, s, clock.now, i)
			}
			db.SetMaxOpenConns(size)

			answers := make([]string, size+1)
			var wg sync.WaitGroup
			for i := range answers {
				wg.Go(func() { answers[i] = postRefresh(t.Context(), prov, i) })
			}
			wg.Wait()
			for i, got := range answers {
				if got != "200" {
					t.Errorf("refresh %d of %d: %s, want 200", i+1, len(answers), got)
				}
			}
			if t.Failed() {
				t.Logf("pool: %+v", db.Stats())
			}
		})
	}
}

// seedRefresh stores the user, the grant and the refresh token number i.
func seedRefresh(t *testing.T, s *oidcsql.Store, now time.Time, i int) {
	t.Helper()
	subject, grantID, scope := fmt.Sprintf("user-%d", i), fmt.Sprintf("grant-%d", i), []string{"openid", "offline_access"}
	seedContractUser(s)(t, &store.User{Subject: subject, Claims: map[string]any{}}, subject, []byte("x"))
	if err := s.Grants().Save(t.Context(), &store.Grant{
		ID: grantID, Subject: subject, ClientID: "rp", Scope: scope, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("Grants.Save: %v", err)
	}
	if err := s.RefreshTokens().Save(t.Context(), &store.RefreshToken{
		ID: fmt.Sprintf("refresh-token-%d", i), ChainID: fmt.Sprintf("chain-%d", i), ClientID: "rp",
		Subject: subject, IssuedSubject: subject, GrantID: grantID, Scope: scope,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), AuthorizationRecorded: true,
	}); err != nil {
		t.Fatalf("RefreshTokens.Save: %v", err)
	}
}

// postRefresh presents refresh token number i and returns the status, with the
// body of a refusal, or "no answer" after ten seconds.
func postRefresh(ctx context.Context, prov *testkit.Provider, i int) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {fmt.Sprintf("refresh-token-%d", i)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, prov.Server.URL+"/oidc/token", strings.NewReader(form.Encode()))
	if err != nil {
		return err.Error()
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("rp", refreshPoolSecret)
	resp, err := prov.HTTPClient(nil).Do(req)
	if errors.Is(err, context.DeadlineExceeded) {
		return "no answer"
	}
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return "200"
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.Status + " " + string(body)
}

func TestPostgres_RefreshOnASmallPool(t *testing.T) {
	t.Parallel()
	runRefreshOnASmallPool(t, newPostgresDBFactory(t), oidcsql.Postgres())
}

func TestMySQL_RefreshOnASmallPool(t *testing.T) {
	t.Parallel()
	runRefreshOnASmallPool(t, newMySQLDBFactory(t, false), oidcsql.MySQL())
}
