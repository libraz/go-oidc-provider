package scenarios_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

type suffixGenerator string

func (g suffixGenerator) Generate(_ context.Context, in op.SubjectGeneratorInput) (op.Subject, error) {
	return op.Subject("acct-" + in.InternalUserID + string(g)), nil
}

// TestGeneratedSubject_UnusableSubIsServerError redeems a code while the
// configured generator returns a sub that cannot be sent as given or that a
// store cannot hold. JSON has no form for an invalid byte, so two users'
// subs would arrive as one.
func TestGeneratedSubject_UnusableSubIsServerError(t *testing.T) {
	t.Parallel()

	for name, format := range map[string]op.AccessTokenFormat{"JWT": op.AccessTokenFormatJWT, "opaque": op.AccessTokenFormatOpaque} {
		for _, tc := range []struct {
			name, suffix string
			want         int
		}{
			{"usable", "", http.StatusOK},
			{"not UTF-8", "\xff", http.StatusInternalServerError},
			{"NUL", "\x00", http.StatusInternalServerError},
			{"too long", strings.Repeat("a", 300), http.StatusInternalServerError},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				f := newServerErrorFixture(t, op.WithSubjectGenerator(suffixGenerator(tc.suffix)), op.WithAccessTokenFormat(format))
				resp := f.post(t, "/token", f.codeForm(f.codeFlow(t, "openid")), nil)
				defer resp.Body.Close()
				if resp.StatusCode != tc.want {
					body, _ := io.ReadAll(resp.Body)
					t.Fatalf("status = %d, want %d: %s", resp.StatusCode, tc.want, body)
				}
				if tc.want == http.StatusOK {
					token, _ := scenariokit.DecodeJSON(t, resp)["id_token"].(string)
					if got := scenariokit.DecodeJWSClaims(t, token)["sub"]; got != "acct-"+scenariokit.DefaultSubject {
						t.Errorf("sub = %v", got)
					}
					return
				}
				requireServerErrorEvent(t, f.events, "token", "subject_project", f.client.ID, false)
			})
		}
	}
}
