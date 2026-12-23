package authorizeendpoint_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/password"
	"github.com/libraz/go-oidc-provider/op"
)

// TestInteraction_LoginHintPrefillsPasswordPrompt requires the password
// prompt to carry the request's login_hint, on the first render and on
// the re-render after a failed attempt.
func TestInteraction_LoginHintPrefillsPasswordPrompt(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		extra url.Values
		want  string
	}{
		{name: "absent", want: ""},
		{name: "present", extra: url.Values{"login_hint": {"alice@example.com"}}, want: "alice@example.com"},
		{
			name:  "present with prompt=login",
			extra: url.Values{"login_hint": {"alice@example.com"}, "prompt": {"login"}},
			want:  "alice@example.com",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			clock := newMovableClock(time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC))
			lazy := &lazyPasswordStore{}
			fix := buildFlowFixture(t, "login-hint", clock,
				op.WithLoginFlow(op.LoginFlow{Primary: op.PrimaryPassword{Store: lazy}}))
			lazy.UserPasswordStore = fix.store.UserPasswords()
			d := newReauthDriver(t, fix)

			path := d.authorize(tc.extra).Path
			env, csrf := d.firstPrompt(path)
			assertUsernameHint(t, env, tc.want)

			stateRef, _ := env["state_ref"].(string)
			resp := d.submit(path, csrf, stateRef, map[string]string{
				password.UsernameFieldName: "somebody-else",
				password.PasswordFieldName: "wrong",
			})
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("failed attempt: status=%d", resp.StatusCode)
			}
			assertUsernameHint(t, decodeMap(t, resp), tc.want)
		})
	}
}

func assertUsernameHint(t *testing.T, env map[string]any, want string) {
	t.Helper()
	if got, _ := env["type"].(string); got != password.PromptType {
		t.Fatalf("prompt type=%q want %q", got, password.PromptType)
	}
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("prompt carries no data object: %v", env)
	}
	if got, _ := data["username_hint"].(string); got != want {
		t.Errorf("username_hint=%q want %q", got, want)
	}
}
