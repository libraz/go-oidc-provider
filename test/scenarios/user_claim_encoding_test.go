package scenarios_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestUserClaim_WithoutJSONIsLeftOut gives an account one claim that has no
// usable JSON. The sign-in goes through and the other claims are released, in
// the ID Token and at /userinfo, signed or not.
func TestUserClaim_WithoutJSONIsLeftOut(t *testing.T) {
	t.Parallel()

	loop := map[string]any{}
	loop["self"] = loop
	for name, value := range map[string]any{
		"panic":            &claimByPointer{},
		"broken JSON":      json.RawMessage(`{bad`),
		"channel":          make(chan int),
		"cycle":            loop,
		"half a surrogate": json.RawMessage(`"\ud800"`),
	} {
		for _, alg := range []string{"", "ES256"} {
			t.Run(name+"/"+alg, func(t *testing.T) {
				t.Parallel()

				f := newServerErrorFixture(t)
				client := f.client.Clone()
				client.Scopes = []string{"openid", "address", "email"}
				client.UserInfoSignedResponseAlg = alg
				if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
					t.Fatalf("UpdateClient: %v", err)
				}
				f.tk.Store.PutUser(t.Context(), &store.User{Subject: scenariokit.DefaultSubject, Claims: map[string]any{
					"email": "a@b.example", "address": map[string]any{"formatted": value},
				}})
				flow := scenariokit.RunCodeFlow(t, f.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
					ClientID: client.ID, RedirectURI: client.RedirectURIs[0], Scope: "openid address email", PKCE: scenariokit.NewPKCEPair(""),
					Extra: url.Values{"claims": {`{"id_token":{"address":null,"email":null}}`}},
				})
				tokens := f.token(t, f.codeForm(flow.Code))
				idToken, _ := tokens.Raw["id_token"].(string)
				requireOnlyEmail(t, "ID Token", scenariokit.DecodeJWSClaims(t, idToken))

				resp := f.get(t, "/userinfo", "Bearer "+tokens.AccessToken)
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("/userinfo status = %d: %s", resp.StatusCode, body)
				}
				released := map[string]any{}
				if alg != "" {
					released = scenariokit.DecodeJWSClaims(t, string(body))
				} else if err := json.Unmarshal(body, &released); err != nil {
					t.Fatalf("/userinfo: %v: %s", err, body)
				}
				requireOnlyEmail(t, "/userinfo", released)
			})
		}
	}
}

func requireOnlyEmail(t *testing.T, where string, claims map[string]any) {
	t.Helper()
	if _, sent := claims["address"]; sent || claims["email"] != "a@b.example" {
		t.Errorf("%s: address = %v, email = %v", where, claims["address"], claims["email"])
	}
}
