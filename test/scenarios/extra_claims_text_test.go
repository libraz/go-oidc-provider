package scenarios_test

import (
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestExtraClaims_UnfaithfulTextIsServerError hands the OP claims it cannot
// sign as given: JSON has no form for a byte that is not UTF-8, so the token
// would carry U+FFFD in its place. The embedder's code is at fault, not the
// client.
func TestExtraClaims_UnfaithfulTextIsServerError(t *testing.T) {
	t.Parallel()

	nested := func(s string) map[string]any {
		return map[string]any{"tenant": []any{map[string]any{"name": s}}}
	}
	grants := map[string]func(*testing.T, map[string]any) *serverErrorFixture{
		"exchange policy": func(t *testing.T, claims map[string]any) *serverErrorFixture {
			t.Helper()
			return newServerErrorFixture(t, op.WithTokenExchangeGrant(op.TokenExchangeGrant{
				Policy: txDecisionPolicy{decision: &op.TokenExchangeDecision{ExtraClaims: claims}},
			}))
		},
		"custom grant, access token": func(t *testing.T, claims map[string]any) *serverErrorFixture {
			t.Helper()
			return newServerErrorFixture(t, op.WithCustomGrant(&faultGrant{resp: op.CustomGrantResponse{
				BoundAccessToken: &op.BoundAccessToken{Subject: "machine", ExtraClaims: claims},
			}}))
		},
		"custom grant, ID token": func(t *testing.T, claims map[string]any) *serverErrorFixture {
			t.Helper()
			return newServerErrorFixture(t, op.WithCustomGrant(&faultGrant{resp: op.CustomGrantResponse{
				BoundAccessToken: &op.BoundAccessToken{Subject: "machine"},
				Subject:          "machine", Scope: []string{"openid"}, ExtraClaims: claims,
			}}))
		},
	}
	for grant, build := range grants {
		for name, tc := range map[string]struct {
			claims map[string]any
			want   int
		}{
			"text":          {nested("日本 \uFFFD"), http.StatusOK},
			"value":         {map[string]any{"tenant": "a\xff"}, http.StatusInternalServerError},
			"nested value":  {nested("a\xff"), http.StatusInternalServerError},
			"nested NUL":    {nested("a\x00"), http.StatusInternalServerError},
			"name of claim": {map[string]any{"ten\xffant": 1}, http.StatusInternalServerError},
		} {
			t.Run(grant+"/"+name, func(t *testing.T) {
				t.Parallel()

				f := build(t, tc.claims)
				form := url.Values{"grant_type": {faultGrantType}}
				if grant == "exchange policy" {
					form = f.exchangeForm(t)
				}
				resp := f.post(t, "/token", form, nil)
				defer resp.Body.Close()
				if resp.StatusCode != tc.want {
					body, _ := io.ReadAll(resp.Body)
					t.Fatalf("status = %d, want %d: %s", resp.StatusCode, tc.want, body)
				}
				if tc.want == http.StatusOK {
					token, _ := scenariokit.DecodeJSON(t, resp)["access_token"].(string)
					if grant != "custom grant, ID token" && fmtJSON(scenariokit.DecodeJWSClaims(t, token)["tenant"]) != fmtJSON(tc.claims["tenant"]) {
						t.Error("the token does not carry the claim as given")
					}
					return
				}
				requireServerErrorEvent(t, f.events, "token", "custom_grant", f.client.ID, grant == "exchange policy")
				if grant == "exchange policy" {
					requireOwnEvent(t, f.events, audit.TokenExchangePolicyError, "extra_claims_unusable")
				}
			})
		}
	}
}
