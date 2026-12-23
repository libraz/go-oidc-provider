package scenarios_test

import (
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestCustomGrant_ChangedCredentialIsNotSent has a handler issue credentials
// that JSON carries unchanged, and ones it would change or that no
// Authorization header can hold. A client gets the credential as issued or a
// server_error, never another string.
func TestCustomGrant_ChangedCredentialIsNotSent(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		value string
		want  int
	}{
		"usable":        {"a.b-c_d~<&>\"\\", http.StatusOK},
		"changed byte":  {"a\xffb", http.StatusInternalServerError},
		"NUL":           {"a\x00b", http.StatusInternalServerError},
		"line feed":     {"a.b.c\n", http.StatusInternalServerError},
		"outside ASCII": {"日本", http.StatusInternalServerError},
	} {
		for member, resp := range map[string]op.CustomGrantResponse{
			"access_token": {AccessToken: tc.value},
			"id_token":     {AccessToken: "opaque", IDToken: tc.value},
		} {
			t.Run(member+"/"+name, func(t *testing.T) {
				t.Parallel()

				f := newServerErrorFixture(t, op.WithCustomGrant(&faultGrant{resp: resp}))
				got := f.post(t, "/token", url.Values{"grant_type": {faultGrantType}}, nil)
				defer got.Body.Close()
				if got.StatusCode != tc.want {
					body, _ := io.ReadAll(got.Body)
					t.Fatalf("status = %d, want %d: %s", got.StatusCode, tc.want, body)
				}
				if tc.want == http.StatusOK {
					if sent := scenariokit.DecodeJSON(t, got)[member]; sent != tc.value {
						t.Errorf("%s = %q, want %q", member, sent, tc.value)
					}
					return
				}
				requireServerErrorEvent(t, f.events, "token", "custom_grant", f.client.ID, false)
			})
		}
	}
}
