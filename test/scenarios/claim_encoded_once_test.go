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
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// changingClaim writes "first" when it is encoded for the first time and fails
// afterwards, like a value that reads a directory or a buffer.
type changingClaim struct {
	calls atomic.Int32
	raw   string
	err   error
}

func (c *changingClaim) MarshalJSON() ([]byte, error) {
	switch {
	case c.calls.Add(1) == 1:
		return []byte(`"first"`), nil
	case c.err != nil:
		return nil, c.err
	case c.raw != "":
		return []byte(c.raw), nil
	}
	panic("no answer for " + unloggedValue)
}

// changingClaims returns the ways a later encoding can differ from the first.
func changingClaims() map[string]*changingClaim {
	return map[string]*changingClaim{
		"error":       {err: errors.New("no record of " + unloggedValue)},
		"panic":       {},
		"broken JSON": {raw: unloggedValue},
		"NUL":         {raw: `"a\u0000"`},
	}
}

// requireNoServerError requires that no request of f failed and that the log
// does not repeat the claim.
func requireNoServerError(t *testing.T, f *serverErrorFixture) {
	t.Helper()
	if got := f.events.EventsByName(string(audit.EndpointServerError)); len(got) != 0 {
		t.Errorf("%d %s events, want none", len(got), audit.EndpointServerError)
	}
	if log := f.operational.String(); strings.Contains(log, unloggedValue) {
		t.Errorf("the log repeats the claim: %s", log)
	}
}

// TestUserClaim_ReleasedAsJudged gives an account a claim whose JSON changes
// between two encodings of one response. The OP releases the JSON it judged.
func TestUserClaim_ReleasedAsJudged(t *testing.T) {
	t.Parallel()

	for name, value := range changingClaims() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, payload, body := releaseAddress(t, map[string]any{"formatted": value}, func() { value.calls.Store(0) })
			for where, got := range map[string][]byte{"ID Token": payload, "/userinfo": body} {
				if !bytes.Contains(got, []byte(`"address":{"formatted":"first"}`)) {
					t.Errorf("%s = %s, want the first address", where, got)
				}
			}
			requireNoServerError(t, f)
		})
	}
}

// releaseAddress signs in an account with that address claim and returns the
// ID Token payload and the /userinfo body. between runs before /userinfo.
func releaseAddress(t *testing.T, address any, between func()) (f *serverErrorFixture, payload, body []byte) {
	t.Helper()
	f = newServerErrorFixture(t)
	client := f.client.Clone()
	client.Scopes = []string{"openid", "address"}
	if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	f.tk.Store.PutUser(t.Context(), &store.User{
		Subject: scenariokit.DefaultSubject, Claims: map[string]any{"address": address},
	})
	flow := scenariokit.RunCodeFlow(t, f.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: client.ID, RedirectURI: client.RedirectURIs[0], Scope: "openid address", PKCE: scenariokit.NewPKCEPair(""),
		Extra: url.Values{"claims": {`{"id_token":{"address":null}}`}},
	})
	tokens := f.token(t, f.codeForm(flow.Code))
	if between != nil {
		between()
	}
	resp := f.get(t, "/userinfo", "Bearer "+tokens.AccessToken)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/userinfo: %d, %v", resp.StatusCode, err)
	}
	return f, jwsPayload(t, tokens.Raw["id_token"]), body
}

// TestExtraClaims_SignedAsJudged is [TestUserClaim_ReleasedAsJudged] for the
// claims of a grant handler, in either token, and of an exchange policy.
func TestExtraClaims_SignedAsJudged(t *testing.T) {
	t.Parallel()

	for grant, site := range extraClaimSites() {
		for name, value := range changingClaims() {
			t.Run(grant+"/"+name, func(t *testing.T) {
				t.Parallel()

				f, payload := site(t, map[string]any{"tenant": value})
				if !bytes.Contains(payload, []byte(`"tenant":"first"`)) {
					t.Errorf("payload = %s, want the first tenant", payload)
				}
				requireNoServerError(t, f)
			})
		}
	}
}

// extraClaimSites run a grant whose code returns claims, and return the payload
// of the token that carries them.
func extraClaimSites() map[string]func(*testing.T, map[string]any) (*serverErrorFixture, []byte) {
	custom := func(t *testing.T, member string, resp op.CustomGrantResponse) (*serverErrorFixture, []byte) {
		t.Helper()
		f := newServerErrorFixture(t, op.WithCustomGrant(&faultGrant{resp: resp}))
		return f, jwsPayload(t, f.token(t, url.Values{"grant_type": {faultGrantType}}).Raw[member])
	}
	return map[string]func(*testing.T, map[string]any) (*serverErrorFixture, []byte){
		"custom grant, access token": func(t *testing.T, claims map[string]any) (*serverErrorFixture, []byte) {
			t.Helper()
			return custom(t, "access_token", op.CustomGrantResponse{
				BoundAccessToken: &op.BoundAccessToken{Subject: "machine", ExtraClaims: claims},
			})
		},
		"custom grant, ID token": func(t *testing.T, claims map[string]any) (*serverErrorFixture, []byte) {
			t.Helper()
			return custom(t, "id_token", op.CustomGrantResponse{
				BoundAccessToken: &op.BoundAccessToken{Subject: "machine"},
				Subject:          "machine", Scope: []string{"openid"}, ExtraClaims: claims,
			})
		},
		"exchange policy": func(t *testing.T, claims map[string]any) (*serverErrorFixture, []byte) {
			t.Helper()
			f := newServerErrorFixture(t, op.WithTokenExchangeGrant(op.TokenExchangeGrant{
				Policy: txDecisionPolicy{decision: &op.TokenExchangeDecision{ExtraClaims: claims}},
			}))
			return f, jwsPayload(t, f.token(t, f.exchangeForm(t)).Raw["access_token"])
		},
	}
}

func jwsPayload(t *testing.T, token any) []byte {
	t.Helper()
	text, _ := token.(string)
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", text)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode the payload: %v", err)
	}
	return payload
}

// TestClaims_LeaveAsTheEncoderWritesThem compares what the OP sends for claims
// of many Go types with the bytes [json.Marshal] gives for them.
func TestClaims_LeaveAsTheEncoderWritesThem(t *testing.T) {
	t.Parallel()

	value := map[string]any{
		"zeta":  []any{1, 1.0, 1e21, int64(1) << 60, json.Number("1.50"), nil, true},
		"alpha": &claimByPointer{raw: `{ "b" : 1.0, "a":"<&>\u2028é" }`},
		"raw":   json.RawMessage(`{ "z":1, "a" : [ 1.0 ] }`),
		"text":  "<&> \xff 日本", "map": map[int]string{10: "a", 9: "b"}, "bytes": []byte("abc"),
		"typed": struct {
			B int `json:"b,omitempty"`
			A string
		}{A: "<"},
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for grant, site := range extraClaimSites() {
		t.Run(grant, func(t *testing.T) {
			t.Parallel()
			if _, payload := site(t, map[string]any{"tenant": value}); !bytes.Contains(payload, append([]byte(`"tenant":`), encoded...)) {
				t.Errorf("payload = %s\nwant tenant %s", payload, encoded)
			}
		})
	}
	t.Run("user claim", func(t *testing.T) {
		t.Parallel()
		_, payload, body := releaseAddress(t, value, nil)
		for where, got := range map[string][]byte{"ID Token": payload, "/userinfo": body} {
			if !bytes.Contains(got, append([]byte(`"address":`), encoded...)) {
				t.Errorf("%s = %s\nwant address %s", where, got, encoded)
			}
		}
	})
}
