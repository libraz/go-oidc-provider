package scenarios_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// claimByPointer writes its own JSON through a method of the pointer.
type claimByPointer struct {
	raw string
	err error
}

func (c *claimByPointer) MarshalJSON() ([]byte, error) {
	if c.err != nil {
		return nil, c.err
	}
	if c.raw == "" {
		panic("claimByPointer: nothing to write for " + unloggedValue)
	}
	return []byte(c.raw), nil
}

// unloggedValue is a claim value an error of the encoder would quote.
const unloggedValue = "090-1234-5678"

// requireSignedAsEncoded requires a token of body to carry the bytes
// [json.Marshal] gives for claims.
func requireSignedAsEncoded(t *testing.T, body, claims map[string]any) {
	t.Helper()
	encoded, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("encode the claims: %v", err)
	}
	member := bytes.Trim(encoded, "{}")
	for _, name := range []string{"access_token", "id_token"} {
		token, _ := body[name].(string)
		if parts := strings.Split(token, "."); len(parts) == 3 {
			payload, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err == nil && bytes.Contains(payload, member) {
				return
			}
		}
	}
	t.Errorf("no token carries %s", member)
}

// TestExtraClaims_UnusableJSONIsServerError hands the OP claims whose JSON it
// cannot sign: not Unicode text, with a NUL character, or none at all. The
// embedder's code is at fault, not the client. A byte that is not UTF-8 in a Go
// string is no such case, since the encoder replaces it.
func TestExtraClaims_UnusableJSONIsServerError(t *testing.T) {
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
			"replaced byte": {nested("日本 \xff"), http.StatusOK},
			"NUL":           {nested("a\x00"), http.StatusInternalServerError},
			"own JSON":      {map[string]any{"tenant": &claimByPointer{raw: "\"a\xff\""}}, http.StatusInternalServerError},
			"no JSON":       {map[string]any{"tenant": make(chan int)}, http.StatusInternalServerError},
			"own error":     {map[string]any{"tenant": &claimByPointer{err: errors.New("no record of " + unloggedValue)}}, http.StatusInternalServerError},
			"number":        {map[string]any{"tenant": json.Number(unloggedValue)}, http.StatusInternalServerError},
			"panic":         {map[string]any{"tenant": &claimByPointer{}}, http.StatusInternalServerError},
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
					body := scenariokit.DecodeJSON(t, resp)
					requireSignedAsEncoded(t, body, tc.claims)
					token, _ := body["access_token"].(string)
					if grant != "custom grant, ID token" && fmtJSON(scenariokit.DecodeJWSClaims(t, token)["tenant"]) != fmtJSON(nested("日本 \uFFFD")["tenant"]) {
						t.Error("the token does not carry the claim")
					}
					return
				}
				if log := f.operational.String(); !strings.Contains(log, `claim \"tenant\": jsontext: `) || strings.Contains(log, unloggedValue) {
					t.Errorf("the log does not give the reason, or repeats the claim: %s", log)
				}
				requireServerErrorEvent(t, f.events, "token", "custom_grant", f.client.ID, grant == "exchange policy")
				if grant == "exchange policy" {
					requireOwnEvent(t, f.events, audit.TokenExchangePolicyError, "extra_claims_unusable")
				}
			})
		}
	}
}
