package scenarios_test

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// paddedUsers answers with the user of sub+" " while on, as a database that
// ignores trailing spaces does.
type paddedUsers struct {
	store.UserStore
	on atomic.Bool
}

func (u *paddedUsers) FindBySubject(ctx context.Context, sub string) (*store.User, error) {
	if u.on.Load() {
		return &store.User{Subject: sub + " "}, nil
	}
	return u.UserStore.FindBySubject(ctx, sub)
}

// TestUserOfAnotherSubject_IsNotTheUser redeems a user's tokens while the user
// store answers with another user. Nothing goes out,
// and the grant survives for when the store answers correctly again.
func TestUserOfAnotherSubject_IsNotTheUser(t *testing.T) {
	t.Parallel()

	env := newSDCodeEnv(t)
	users := &paddedUsers{UserStore: env.users.UserStore}
	env.users.UserStore = users
	tok := env.issue(t)
	users.on.Store(true)

	code, body := userinfoGet(t, env.tk, tok.AccessToken)
	if code != http.StatusUnauthorized {
		t.Errorf("/userinfo status = %d body = %s, want 401", code, body)
	}
	status, refused := sdRefresh(t, env.tk, tok.RefreshToken, sdClientID, sdSecret)
	if status != http.StatusInternalServerError || refused["error"] != "server_error" {
		t.Errorf("refresh status = %d body = %v, want 500 server_error", status, refused)
	}
	if n := len(env.capture.EventsByName(string(audit.EndpointServerError))); n != 1 {
		t.Errorf("%d %s events, want 1", n, audit.EndpointServerError)
	}

	users.on.Store(false)
	if status, body := sdRefresh(t, env.tk, tok.RefreshToken, sdClientID, sdSecret); status != http.StatusOK {
		t.Errorf("refresh after the store recovered: status = %d body = %v, want 200", status, body)
	}
}

func userinfoGet(t *testing.T, tk *testkit.Provider, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tk.Server.URL+"/oidc/userinfo", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("GET /userinfo: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /userinfo: %v", err)
	}
	return resp.StatusCode, string(body)
}
