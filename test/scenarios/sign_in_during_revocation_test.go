package scenarios_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// removableUsers stops resolving every subject once gone is set.
type removableUsers struct {
	store.UserStore
	gone atomic.Bool
}

func (u *removableUsers) FindBySubject(ctx context.Context, subject string) (*store.User, error) {
	if u.gone.Load() {
		return nil, store.ErrNotFound
	}
	return u.UserStore.FindBySubject(ctx, subject)
}

// steppedStore runs beforeTx once ahead of a transaction and afterDelete once
// after a grant record was deleted.
type steppedStore struct {
	*inmem.Store
	beforeTx, afterDelete atomic.Pointer[func()]
}

func runOnce(hook *atomic.Pointer[func()]) {
	if f := hook.Swap(nil); f != nil {
		(*f)()
	}
}

func (s *steppedStore) BeginTx(ctx context.Context) (store.Tx, error) {
	runOnce(&s.beforeTx)
	return s.Store.BeginTx(ctx)
}

func (s *steppedStore) Grants() store.GrantStore {
	return steppedGrants{s.Store.Grants().(store.GrantClientLister), &s.afterDelete}
}

type steppedGrants struct {
	store.GrantClientLister
	afterDelete *atomic.Pointer[func()]
}

func (g steppedGrants) Delete(ctx context.Context, id string) error {
	err := g.GrantClientLister.Delete(ctx, id)
	runOnce(g.afterDelete)
	return err
}

// signInDuringRevocation is an OP whose RevokeSubject has returned after a
// sign-in completed while it ran. The sign-in had passed every check of the
// user before the call began, and it created a new grant.
type signInDuringRevocation struct {
	*sdCodeEnv
	mem   *inmem.Store
	users *removableUsers
	code  string
	tok   scenariokit.TokenResponse // of code, when redeemed during the call
}

func newSignInDuringRevocation(t *testing.T, userGone, redeemDuring bool) *signInDuringRevocation {
	t.Helper()
	ctx := t.Context()
	mem := inmem.New()
	mem.PutUser(ctx, &store.User{Subject: scenariokit.DefaultSubject})
	users := &removableUsers{UserStore: mem.Users()}
	stepped := &steppedStore{Store: mem}
	hash, err := op.HashClientSecret(sdSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithStore(stepped), op.WithUserStore(users), op.WithFirstPartyClients(sdClientID),
		op.WithStaticClients(op.ConfidentialClient{
			ID: sdClientID, SecretHash: hash, RedirectURIs: []string{sdCallback}, Scopes: []string{"openid", "profile"},
			GrantTypes: []string{"authorization_code", "refresh_token"},
		}),
	))
	e := &signInDuringRevocation{sdCodeEnv: &sdCodeEnv{tk: tk}, mem: mem, users: users}
	signIn := func() string {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatalf("cookiejar.New: %v", err)
		}
		f := &fpcFixture{t: t, tk: tk, cl: tk.HTTPClient(jar)}
		w := f.run(fpcRequest{
			clientID: sdClientID, redirect: sdCallback, scope: "openid profile",
			fetchSite: "same-origin", subject: scenariokit.DefaultSubject,
		})
		if w.sawConsent() {
			t.Fatal("a consent page was shown to the user of a first-party client")
		}
		f.requireCode(w, sdCallback)
		return w.redirect.Query().Get("code")
	}
	signIn()
	before := e.grantIDs(t)

	deleted, finish, revoked := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	afterDelete := func() {
		close(deleted)
		<-finish
	}
	// The completion waits here until the call has deleted the old grant.
	beforeTx := func() {
		users.gone.Store(userGone)
		stepped.afterDelete.Store(&afterDelete)
		go func() { revoked <- tk.OP.RevokeSubject(ctx, scenariokit.DefaultSubject) }()
		<-deleted
	}
	stepped.beforeTx.Store(&beforeTx)
	func() {
		defer close(finish)
		e.code = signIn()
		if redeemDuring {
			e.tok = e.exchange(t, e.code, scenariokit.DefaultPKCEVerifier)
		}
	}()
	if err := <-revoked; err != nil {
		t.Fatalf("RevokeSubject: %v", err)
	}
	if after := e.grantIDs(t); len(after) != 1 || slices.Equal(after, before) {
		t.Fatalf("grants = %v after the call and %v before, want a new one", after, before)
	}
	return e
}

func (e *signInDuringRevocation) grantIDs(t *testing.T) []string {
	t.Helper()
	grants, err := e.mem.Grants().ListBySubject(t.Context(), scenariokit.DefaultSubject)
	if err != nil {
		t.Fatalf("ListBySubject: %v", err)
	}
	ids := make([]string, 0, len(grants))
	for _, g := range grants {
		ids = append(ids, g.ID)
	}
	return ids
}

// expectTokensRefused fails unless the tokens redeemed during the call are dead.
func (e *signInDuringRevocation) expectTokensRefused(t *testing.T) {
	t.Helper()
	if status, _, body := callUserinfo(t, e.tk, e.tok.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("/userinfo = %d %v, want 401", status, body)
	}
	status, body := sdRefresh(t, e.tk, e.tok.RefreshToken, sdClientID, sdSecret)
	sdExpectInvalidGrant(t, "refresh", status, body)
}

// TestRevokeSubject_SignInCompletesWhileItRuns pins the two ways the godoc of
// [op.Provider.RevokeSubject] names to end the access such a sign-in gives.
func TestRevokeSubject_SignInCompletesWhileItRuns(t *testing.T) {
	t.Parallel()
	for name, redeemDuring := range map[string]bool{"redeemed during the call": true, "redeemed after the call": false} {
		t.Run("user removed before the call, code "+name, func(t *testing.T) {
			t.Parallel()
			e := newSignInDuringRevocation(t, true, redeemDuring)
			if !redeemDuring {
				e.tok = e.exchange(t, e.code, scenariokit.DefaultPKCEVerifier)
			}
			sdExpectInvalidGrant(t, "authorization_code", e.tok.StatusCode, e.tok.Raw)
		})
	}
	redeemed := func(t *testing.T) *signInDuringRevocation {
		t.Helper()
		e := newSignInDuringRevocation(t, false, true)
		if e.tok.StatusCode != http.StatusOK || e.tok.AccessToken == "" || e.tok.RefreshToken == "" {
			t.Fatalf("exchange during the call: %d %v", e.tok.StatusCode, e.tok.Raw)
		}
		return e
	}
	t.Run("user removed after the call", func(t *testing.T) {
		t.Parallel()
		e := redeemed(t)
		e.users.gone.Store(true)
		e.expectTokensRefused(t)
	})
	repeat := func(t *testing.T, e *signInDuringRevocation) {
		t.Helper()
		if err := e.tk.OP.RevokeSubject(t.Context(), scenariokit.DefaultSubject); err != nil {
			t.Fatalf("RevokeSubject again: %v", err)
		}
		if left := e.grantIDs(t); len(left) != 0 {
			t.Errorf("grants after the second call = %v, want none", left)
		}
	}
	t.Run("call repeated, tokens", func(t *testing.T) {
		t.Parallel()
		e := redeemed(t)
		repeat(t, e)
		e.expectTokensRefused(t)
	})
	t.Run("call repeated, code", func(t *testing.T) {
		t.Parallel()
		e := newSignInDuringRevocation(t, false, false)
		repeat(t, e)
		tok := e.exchange(t, e.code, scenariokit.DefaultPKCEVerifier)
		sdExpectInvalidGrant(t, "authorization_code", tok.StatusCode, tok.Raw)
	})
}
