package scenarios_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const malformedParameterText = "holds a control character or is not valid UTF-8"

// TestRequestParameters_UndecodedValueIsText: a credential that the OP may
// hand on without decoding it is held to the text rule, so an embedder's
// resolver or store never sees a control character.
func TestRequestParameters_UndecodedValueIsText(t *testing.T) {
	t.Parallel()

	tk, _ := newParameterCodeProvider(t)
	exchange := func(param string) url.Values {
		form := url.Values{
			"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"subject_token":      {"never-issued"},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		}
		form.Del(param)
		return form
	}
	for param, tc := range map[string]struct {
		path  string
		form  url.Values
		plain string
	}{
		"login_hint_token": {"/oidc/bc-authorize", url.Values{"scope": {"openid"}}, "unknown_user_id"},
		"subject_token":    {"/oidc/token", exchange("subject_token"), "unsupported_grant_type"},
		"actor_token":      {"/oidc/token", exchange("actor_token"), "unsupported_grant_type"},
	} {
		t.Run(param, func(t *testing.T) {
			t.Parallel()
			if _, code := postParameters(t, tk, tc.path, tc.form, param, "a.b.c"); code != tc.plain {
				t.Errorf("plain text: %s, want %s", code, tc.plain)
			}
			for _, value := range []string{"a.b\x00.c", "a.b\x01.c", "a.b.c\xff"} {
				if status, code := postParameters(t, tk, tc.path, tc.form, param, value); status != http.StatusBadRequest || code != "invalid_request" {
					t.Errorf("%q: %d %s, want 400 invalid_request", value, status, code)
				}
			}
		})
	}
}

// TestRequestParameters_RepeatedResourceWithMalformedValue: the text rule
// comes before the one about repeats.
func TestRequestParameters_RepeatedResourceWithMalformedValue(t *testing.T) {
	t.Parallel()

	tk := testkit.NewProvider(t)
	for value, want := range map[string]string{
		"https://b.example/":     "invalid_target",
		"https://b.example/\x01": "invalid_request",
	} {
		q := url.Values{"client_id": {"rp"}, "resource": {"https://a.example/", value}}
		if status, body := authorizePage(t, tk, q); status != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("%q: %d %.200s, want 400 %s", value, status, body, want)
		}
	}
}

// TestRequestParameters_MalformedRequestURI: a request_uri that is no text is
// invalid_request, one that names nothing is invalid_request_uri.
func TestRequestParameters_MalformedRequestURI(t *testing.T) {
	t.Parallel()

	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithFeature(feature.PAR), op.WithFeature(feature.JAR)))
	tk.RegisterClient(t, testkit.ClientFixture{
		ID: "rp", PublicClient: true, RedirectURIs: []string{"https://rp.testkit.invalid/cb"},
		GrantTypes: []string{grant.AuthorizationCode.String()},
	})
	for _, prefix := range []string{"urn:ietf:params:oauth:request_uri:", "https://rp.testkit.invalid/"} {
		for suffix, want := range map[string]string{
			"never-issued": "invalid_request_uri", "a\x01": malformedParameterText, "a\xff": malformedParameterText,
		} {
			status, body := authorizePage(t, tk, url.Values{"client_id": {"rp"}, "request_uri": {prefix + suffix}})
			if status != http.StatusBadRequest || !strings.Contains(body, want) {
				t.Errorf("%q: %d %.200s, want 400 %s", prefix+suffix, status, body, want)
			}
		}
	}
}

// TestRequestParameters_JWTBearer: the OP decodes the assertion itself, so a
// malformed one is a bad grant; the parameters beside it are text.
func TestRequestParameters_JWTBearer(t *testing.T) {
	t.Parallel()

	f := newJBGFixture(t, jbgConfig{})
	assertion := f.sign(t, f.plainClaims("alice"), "")
	for _, value := range []string{assertion + "\x00", assertion + "\xff", "a\x01.b.c"} {
		if resp := f.post(t, jbgReq{assertion: value}); resp.status != http.StatusBadRequest || resp.errCode() != "invalid_grant" {
			t.Errorf("assertion ending %q: %d %v, want 400 invalid_grant", value[len(value)-4:], resp.status, resp.body)
		}
	}
	for _, param := range []string{"resource", "authorization_details"} {
		for _, value := range unstorableValues(param) {
			resp := f.post(t, jbgReq{assertion: assertion, extra: url.Values{param: {value}}})
			if resp.status != http.StatusBadRequest || resp.errCode() != "invalid_request" {
				t.Errorf("%s=%q: %d %v, want 400 invalid_request", param, value, resp.status, resp.body)
			}
		}
	}
	// None of the refusals used the assertion up.
	f.expectOK(t, f.post(t, jbgReq{assertion: assertion + "\r\n"}))
}

// TestRequestParameters_ClientIDMetadataDocument: a client known by its
// document gets the same answers, and no document is fetched for a client_id
// that is no text.
func TestRequestParameters_ClientIDMetadataDocument(t *testing.T) {
	t.Parallel()

	srv, id := newDoc(t, nil)
	e := newCDEnv(t, cdCfg{})
	for _, bad := range []string{id + "\x00", id + "\x01", id + "\xff"} {
		requireRefusedUnfetched(t, e, srv, bad)
	}
	f := e.newFlow(t, id, "")
	f.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	f.authorize(t, f.authorizeQuery("")).requireInteraction(t)
	for _, param := range []string{"state", "nonce", "scope", "login_hint", "resource", "claims", "max_age"} {
		for _, value := range unstorableValues(param) {
			q := f.authorizeQuery("")
			q.Set(param, value)
			p := f.authorize(t, q)
			if p.location == nil || p.location.Query().Get("error") != "invalid_request" || strings.Contains(p.location.RawQuery, "%01") {
				t.Errorf("%s=%q: %d %v, want invalid_request sent to the client", param, value, p.status, p.location)
			}
		}
	}
}

func authorizePage(t *testing.T, tk *testkit.Provider, q url.Values) (int, string) {
	t.Helper()
	f := &cdFlow{e: &cdEnv{tk: tk}, client: tk.HTTPClient(nil)}
	p := f.authorize(t, q)
	return p.status, p.body
}
