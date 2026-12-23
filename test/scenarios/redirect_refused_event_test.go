package scenarios_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestRedirectRefused_IsTheSameEventEverywhere sends each endpoint that takes
// a redirect URI one the client never listed and one it lists but the OP does
// not redirect to. An operator tells the record to repair from noise.
func TestRedirectRefused_IsTheSameEventEverywhere(t *testing.T) {
	t.Parallel()

	const (
		usable   = "https://rp.example/cb"
		readsAs  = "https://0x7f.1/cb" // a browser opens 127.0.0.1
		stranger = "https://other.example/cb"
	)
	pkce := scenariokit.NewPKCEPair("")
	authorization := func(target string) url.Values {
		return url.Values{
			"client_id": {"server-error-rp"}, "redirect_uri": {target}, "response_type": {"code"}, "scope": {"openid"},
			"state": {"s"}, "nonce": {"n"}, "code_challenge": {pkce.Challenge}, "code_challenge_method": {"S256"},
		}
	}
	calls := map[string]func(t *testing.T, f *serverErrorFixture, target string) *http.Response{
		"authorize": func(t *testing.T, f *serverErrorFixture, target string) *http.Response {
			return f.get(t, "/auth?"+authorization(target).Encode(), "")
		},
		"par": func(t *testing.T, f *serverErrorFixture, target string) *http.Response {
			return f.post(t, "/par", authorization(target), nil)
		},
		"end_session": func(t *testing.T, f *serverErrorFixture, target string) *http.Response {
			query := url.Values{"client_id": {f.client.ID}, "post_logout_redirect_uri": {target}}
			return f.get(t, "/end_session?"+query.Encode(), "")
		},
	}
	for endpoint, call := range calls {
		for _, tc := range []struct {
			target     string
			registered string
		}{
			{usable, ""}, {readsAs, "true"}, {stranger, "false"},
		} {
			if endpoint == "end_session" && tc.registered == "true" {
				continue // needs a finished logout, see TestRedirectURISpelling_LogoutGoesToTheRegisteredHost
			}
			t.Run(endpoint+" "+tc.target, func(t *testing.T) {
				t.Parallel()

				f := newServerErrorFixture(t, op.WithFeature(feature.PAR))
				client := f.client.Clone()
				client.RedirectURIs = []string{usable, readsAs}
				client.PostLogoutRedirectURIs = client.RedirectURIs
				if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
					t.Fatal(err)
				}
				resp := call(t, f, tc.target)
				defer resp.Body.Close()

				got := f.events.EventsByName(string(audit.RedirectURIMismatch))
				if tc.registered == "" {
					if len(got) != 0 {
						t.Errorf("a usable target raised %v", got)
					}
					return
				}
				if len(got) != 1 {
					t.Fatalf("status = %d, %d events, want 1: %v", resp.StatusCode, len(got), f.events.Events())
				}
				for key, want := range map[string]string{
					"endpoint": endpoint, "redirect_uri": tc.target, "registered": tc.registered, "client_id": client.ID,
				} {
					if value := auditValue(got[0], key); value != want {
						t.Errorf("%s = %q, want %q", key, value, want)
					}
				}
			})
		}
	}
}
