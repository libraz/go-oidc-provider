package op_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestLogin_SubjectMustBeInUserStore requires a sign-in whose credential is
// right but whose subject the user store answers with ErrNotFound to end
// without a code and without a session. The same credential signs in once
// the store reports the subject.
func TestLogin_SubjectMustBeInUserStore(t *testing.T) {
	t.Parallel()

	// The credentials outlive the user record, as a passkey or an external
	// password table does when an account is disabled in the directory.
	passwordLogin := func(t *testing.T) (*ucFixture, func(ucPage) *http.Response) {
		t.Helper()
		credentials := inmem.New()
		hash, err := op.HashPassword(ucPassword)
		if err != nil {
			t.Fatalf("HashPassword: %v", err)
		}
		credentials.PutUserWithPassword(context.Background(), &store.User{Subject: ucSubject}, ucUsername, hash)
		f := newUCFixture(t, ucJSONDriver, func(*ucFixture) op.LoginFlow {
			return op.LoginFlow{Primary: op.PrimaryPassword{Store: credentials.UserPasswords()}}
		})
		return f, func(p ucPage) *http.Response { return f.post(p, ucCredentials()) }
	}
	passkeyLogin := func(t *testing.T) (*ucFixture, func(ucPage) *http.Response) {
		t.Helper()
		f := newUCFixture(t, ucSPA, func(f *ucFixture) op.LoginFlow { return op.LoginFlow{Primary: f.passkeyStep()} })
		key := f.enrollPasskey(ucSubject)
		return f, func(p ucPage) *http.Response { return f.assertPasskey(p, key, ucSubject) }
	}

	for name, setup := range map[string]func(*testing.T) (*ucFixture, func(ucPage) *http.Response){
		"password": passwordLogin,
		"passkey":  passkeyLogin,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, login := setup(t) //nolint:bodyclose // the body login returns is closed below.

			p := f.open(ucClient)
			resp := login(p)
			// The consent prompt may come first; approving it ends the chain.
			if resp.StatusCode == http.StatusOK {
				next := f.page(resp, p.target, p.csrf)
				resp = f.post(next, map[string]string{"approved_scopes": "openid profile"})
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
				t.Errorf("absent subject: status=%d location=%q body=%s, want 400 and no redirect",
					resp.StatusCode, resp.Header.Get("Location"), body)
			}
			silent := f.authorize(ucClient, url.Values{"prompt": {"none"}})
			if got := silent.Query().Get("error"); got != "login_required" {
				t.Errorf("prompt=none after the refusal: %s, want login_required", silent)
			}

			f.newBrowser()
			f.st.PutUser(context.Background(), &store.User{Subject: ucSubject})
			p = f.open(ucClient)
			claims := f.idToken(ucClient, f.code(f.terminal(p, login(p)))) //nolint:bodyclose // terminal closes the body.
			if claims["sub"] == nil {
				t.Error("present subject: id_token carries no sub")
			}
		})
	}
}
