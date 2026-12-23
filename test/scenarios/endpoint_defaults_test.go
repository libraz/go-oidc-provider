package scenarios_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// sendRaw sends one request, a form when form is not nil, and returns the
// answer unread by any helper.
func sendRaw(t *testing.T, tk *testkit.Provider, method, path string, form url.Values, header map[string]string) (int, http.Header, string) {
	t.Helper()
	var body io.Reader = http.NoBody
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(t.Context(), method, tk.Server.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, value := range header {
		req.Header.Set(name, value)
	}
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(raw)
}

const spaOrigin = "https://spa.test.invalid"

// requireReadableChallenge checks that a script at spaOrigin can read the
// refusal and its challenge.
func requireReadableChallenge(t *testing.T, h http.Header) {
	t.Helper()
	if got := h.Get("Access-Control-Allow-Origin"); got != spaOrigin {
		t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, spaOrigin)
	}
	if got := h.Get("Access-Control-Expose-Headers"); !strings.Contains(got, "WWW-Authenticate") {
		t.Errorf("Access-Control-Expose-Headers = %q, want WWW-Authenticate in it", got)
	}
}

// TestScenario_ERR_022_ChallengeIsReadableAcrossOrigins calls /userinfo
// without a token from an allowed origin.
//
// Spec: RFC 6750 §3 / Fetch Standard, CORS protocol.
func TestScenario_ERR_022_ChallengeIsReadableAcrossOrigins(t *testing.T) {
	t.Parallel()
	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithCORSOrigins(spaOrigin)))
	status, h, _ := sendRaw(t, tk, http.MethodGet, "/oidc/userinfo", nil, map[string]string{"Origin": spaOrigin})
	if status != http.StatusUnauthorized || h.Get("WWW-Authenticate") == "" {
		t.Errorf("/userinfo = %d with challenge %q, want 401 with one", status, h.Get("WWW-Authenticate"))
	}
	requireReadableChallenge(t, h)
}

// TestScenario_COR_012_EarlyTokenErrorCarriesCORS fails before a client is
// identified.
//
// Spec: RFC 6749 §3.2 (error path).
func TestScenario_COR_012_EarlyTokenErrorCarriesCORS(t *testing.T) {
	t.Parallel()
	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithCORSOrigins(spaOrigin)))
	form := url.Values{"grant_type": {"authorization_code"}}
	status, h, body := sendRaw(t, tk, http.MethodPost, "/oidc/token", form, map[string]string{"Origin": spaOrigin})
	if status != http.StatusUnauthorized || !strings.Contains(body, "invalid_client") {
		t.Errorf("/token = %d %s, want 401 invalid_client", status, body)
	}
	requireReadableChallenge(t, h)
	_, h, _ = sendRaw(t, tk, http.MethodPost, "/oidc/token", form, map[string]string{"Origin": "https://other.test.invalid"})
	if got := h.Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("another origin gets Access-Control-Allow-Origin %q", got)
	}
}

// requireAssertionTypeRefused sends a client_assertion under types.
func requireAssertionTypeRefused(t *testing.T, types ...string) {
	t.Helper()
	tk := testkit.NewProvider(t)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {"c"}, "client_assertion": {"x.y.z"}}
	if len(types) > 0 {
		form["client_assertion_type"] = types
	}
	status, _, body := sendRaw(t, tk, http.MethodPost, "/oidc/token", form, nil)
	if status != http.StatusBadRequest || !strings.Contains(body, `"invalid_request"`) {
		t.Errorf("client_assertion_type %q: %d %s, want 400 invalid_request", types, status, body)
	}
}

// TestScenario_CA_CSJWT_01_AssertionWithoutItsType leaves the type out.
//
// Spec: RFC 7521 §4.2.
func TestScenario_CA_CSJWT_01_AssertionWithoutItsType(t *testing.T) {
	t.Parallel()
	requireAssertionTypeRefused(t)
}

// TestScenario_CA_CSJWT_02_AssertionOfAnotherType names another type.
//
// Spec: RFC 7521 §4.2.
func TestScenario_CA_CSJWT_02_AssertionOfAnotherType(t *testing.T) {
	t.Parallel()
	requireAssertionTypeRefused(t, "urn:ietf:params:oauth:client-assertion-type:saml2-bearer")
}

// signedInTokens signs one browser in and returns the tokens of the flow and
// of one refresh.
func signedInTokens(t *testing.T) (tk *testkit.Provider, browser *http.Client, clientID, secret string, first, second scenariokit.TokenResponse) {
	t.Helper()
	tk = testkit.NewProvider(t)
	rp, secret := clRegisterRP(t, tk, "rp-logout")
	clSeedAlice(t, tk)
	browser = newBCLBrowser(t, tk)
	pkce := scenariokit.NewPKCEPair("")
	flow := scenariokit.RunCodeFlowWithClient(t, tk, browser, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: rp.ID, RedirectURI: rp.RedirectURIs[0], Scope: "openid", PKCE: pkce,
	})
	first = scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: rp.RedirectURIs[0], Verifier: pkce.Verifier, ClientID: rp.ID, ClientSecret: secret,
	})
	second = postRefreshToken(t, tk, first.RefreshToken, rp.ID, secret)
	if second.StatusCode != http.StatusOK || userInfoStatus(t, tk, second.AccessToken) != http.StatusOK {
		t.Fatalf("before logout: refresh = %d %v", second.StatusCode, second.Raw)
	}
	return tk, browser, rp.ID, secret, first, second
}

// TestScenario_SBT_002_LogoutEndsTheTokensOfTheSession refreshes, signs out and
// tries every token again; offline_access was not requested.
//
// Spec: RFC 6749 §1.5, §10.4 / OIDC Core §11.
func TestScenario_SBT_002_LogoutEndsTheTokensOfTheSession(t *testing.T) {
	t.Parallel()
	tk, browser, id, secret, first, second := signedInTokens(t)
	endSessionAndDrain(t, tk, browser, first.IDToken)
	for name, token := range map[string]string{"first": first.AccessToken, "refreshed": second.AccessToken} {
		if got := userInfoStatus(t, tk, token); got != http.StatusUnauthorized {
			t.Errorf("%s access token after logout: %d, want 401", name, got)
		}
	}
	if got := postRefreshToken(t, tk, second.RefreshToken, id, secret); got.StatusCode != http.StatusBadRequest || got.Raw["error"] != "invalid_grant" {
		t.Errorf("refresh after logout: %d %v, want 400 invalid_grant", got.StatusCode, got.Raw)
	}
}

// TestScenario_ES_021_LogoutEndsTheSessionAndUnusedCodes signs out with a code
// not yet redeemed.
//
// Spec: OIDC RP-Initiated Logout §2 / OIDC Core §11.
func TestScenario_ES_021_LogoutEndsTheSessionAndUnusedCodes(t *testing.T) {
	t.Parallel()
	tk, browser, id, secret, first, _ := signedInTokens(t)
	params := scenariokit.AuthorizeParams{
		ClientID: id, RedirectURI: "https://rp.testkit.invalid/callback", Scope: "openid", PKCE: scenariokit.NewPKCEPair(""),
	}
	pending := scenariokit.RunCodeFlowWithClient(t, tk, browser, scenariokit.DefaultSubject, params)
	if pending.Code == "" {
		t.Fatalf("no second code: %+v", pending)
	}
	endSessionAndDrain(t, tk, browser, first.IDToken)
	got := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
		Code: pending.Code, RedirectURI: params.RedirectURI, Verifier: params.PKCE.Verifier, ClientID: id, ClientSecret: secret,
	})
	if got.StatusCode != http.StatusBadRequest || got.Raw["error"] != "invalid_grant" {
		t.Errorf("a code from before the logout: %d %v, want 400 invalid_grant", got.StatusCode, got.Raw)
	}
	params.Extra = url.Values{"prompt": {"none"}}
	if silent := scenariokit.RunCodeFlowWithClient(t, tk, browser, scenariokit.DefaultSubject, params); silent.Error != "login_required" {
		t.Errorf("prompt=none after the logout: %+v, want login_required", silent)
	}
}

// requireLogoutPage checks for an HTML page shown in place of a redirect.
func requireLogoutPage(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") || resp.Header.Get("Location") != "" {
		t.Fatalf("/end_session = %d %v, want 200 HTML", resp.StatusCode, resp.Header)
	}
	return string(raw)
}

// TestScenario_ES_001_AsksBeforeLogoutWithoutASession opens /end_session with
// no session and no hint.
//
// Spec: OIDC RP-Initiated Logout §2.
func TestScenario_ES_001_AsksBeforeLogoutWithoutASession(t *testing.T) {
	t.Parallel()
	tk := testkit.NewProvider(t)
	resp := mustPairwiseGET(t, newBCLBrowser(t, tk), tk.Server.URL+"/oidc/end_session")
	defer resp.Body.Close()
	if page := requireLogoutPage(t, resp); !strings.Contains(page, "<form") || strings.Contains(page, "<script") {
		t.Errorf("want a form the user submits:\n%s", page)
	}
}

// TestScenario_ES_012_HintWithoutARedirectEndsOnAPage signs out with a hint and
// no post_logout_redirect_uri.
//
// Spec: OIDC RP-Initiated Logout §2.
func TestScenario_ES_012_HintWithoutARedirectEndsOnAPage(t *testing.T) {
	t.Parallel()
	tk, browser, _, _, first, _ := signedInTokens(t)
	resp := mustPairwiseGET(t, browser, tk.Server.URL+"/oidc/end_session?"+url.Values{"id_token_hint": {first.IDToken}}.Encode())
	defer resp.Body.Close()
	requireLogoutPage(t, resp)
	if got := userInfoStatus(t, tk, first.AccessToken); got != http.StatusUnauthorized {
		t.Errorf("access token after logout: %d, want 401", got)
	}
}

// TestScenario_DEV_008_StoresThePendingRequest reads the record behind a
// device code.
//
// Spec: RFC 8628 §3.1.
func TestScenario_DEV_008_StoresThePendingRequest(t *testing.T) {
	t.Parallel()
	const api = "https://api.example.com"
	p := newDevProviderWithResources(t, []string{"openid", "profile"}, []string{api})
	status, body, _ := p.deviceAuthForm(t, url.Values{"scope": {"openid"}, "resource": {api}})
	code, _ := body["device_code"].(string)
	if status != http.StatusOK || code == "" {
		t.Fatalf("/device_authorization = %d %v", status, body)
	}
	rec, err := p.tk.Store.DeviceCodes().FindByDeviceCode(t.Context(), code)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ClientID != p.client.ID || strings.Join(rec.Scope, " ") != "openid" || strings.Join(rec.Resource, " ") != api || rec.Status != store.DeviceCodeStatusPending {
		t.Errorf("record = %+v", rec)
	}
}

// TestScenario_DEV_021_IDTokenHoldsNoScopeClaims redeems a device code of a
// user with a name and an e-mail address.
//
// Spec: OIDC Core §5.4.
func TestScenario_DEV_021_IDTokenHoldsNoScopeClaims(t *testing.T) {
	t.Parallel()
	p := newDevProvider(t, []string{"openid", "profile", "email"})
	clSeedAlice(t, p.tk)
	code := p.issueDeviceCode(t, "openid profile email")
	p.approveDeviceCode(t, code, scenariokit.DefaultSubject)
	status, body := p.tokenForm(t, url.Values{"grant_type": {devURNDeviceCode}, "device_code": {code}})
	if status != http.StatusOK {
		t.Fatalf("/token = %d %v", status, body)
	}
	idToken, _ := body["id_token"].(string)
	access, _ := body["access_token"].(string)
	claims := scenariokit.DecodeJWSClaims(t, idToken)
	_, _, info := callUserinfo(t, p.tk, access)
	for _, name := range []string{"name", "given_name", "email"} {
		if _, ok := claims[name]; ok || info[name] == nil {
			t.Errorf("%s: in the ID Token = %t, at /userinfo = %v", name, ok, info[name])
		}
	}
}

// TestScenario_RI_012_DeviceRequestTakesOneResource sends one resource value,
// then several.
//
// Spec: RFC 8707 §2.
func TestScenario_RI_012_DeviceRequestTakesOneResource(t *testing.T) {
	t.Parallel()
	const first, second = "https://api.example.com/", "https://files.example.com/"
	p := newDevProviderWithResources(t, []string{"openid"}, []string{first, second})
	if status, body, _ := p.deviceAuthForm(t, url.Values{"scope": {"openid"}, "resource": {first}}); status != http.StatusOK {
		t.Errorf("one registered resource: %d %v, want 200", status, body)
	}
	for _, values := range [][]string{{"not a uri"}, {first, second}, {first, "not a uri"}, {"not a uri", first}} {
		status, body, _ := p.deviceAuthForm(t, url.Values{"scope": {"openid"}, "resource": values})
		if status != http.StatusBadRequest || body["error"] != "invalid_target" {
			t.Errorf("%q: %d %v, want 400 invalid_target", values, status, body)
		}
	}
}

// TestScenario_TFJ_029_AccessTokenCarriesThePairwiseSubject compares the
// subjects of the two tokens of one flow.
//
// Spec: OIDC Core §8.1.
func TestScenario_TFJ_029_AccessTokenCarriesThePairwiseSubject(t *testing.T) {
	t.Parallel()
	tk := newPairwiseProvider(t)
	clSeedAlice(t, tk)
	const callback = "https://rp-pairwise.example.com/cb"
	client := pairwiseClient(t, tk, "rp-pairwise-at", callback)
	tok := runPairwiseTokenFlow(t, tk, client, callback, "openid email")
	access, id := scenariokit.DecodeJWSClaims(t, tok.AccessToken), scenariokit.DecodeJWSClaims(t, tok.IDToken)
	if access["sub"] == nil || access["sub"] != id["sub"] || access["sub"] == scenariokit.DefaultSubject {
		t.Errorf("sub = %v in the access token and %v in the ID Token", access["sub"], id["sub"])
	}
	if access["client_id"] != client.ID || access["scope"] != "openid email" {
		t.Errorf("client_id = %v, scope = %v", access["client_id"], access["scope"])
	}
}

// TestScenario_PW_27_SectorIsTheHostOfItsURI varies the case, port and path of
// the sector URI, then its host.
//
// Spec: OIDC Core §8.1.
func TestScenario_PW_27_SectorIsTheHostOfItsURI(t *testing.T) {
	t.Parallel()
	tk := newPairwiseProvider(t)
	clSeedAlice(t, tk)
	sub := func(id, sector string) any {
		callback := "https://" + id + ".example.com/cb"
		client := pairwiseClient(t, tk, id, callback)
		client.SectorIdentifierURI = sector
		if err := tk.Store.UpdateClient(t.Context(), client); err != nil {
			t.Fatal(err)
		}
		return scenariokit.DecodeJWSClaims(t, runPairwiseTokenFlow(t, tk, client, callback, "openid").IDToken)["sub"]
	}
	want := sub("rp-a", "https://sector.example.com/a.json")
	if got := sub("rp-b", "https://Sector.Example.com:8443/other/b.json"); got != want {
		t.Errorf("same host, other spelling: sub = %v, want %v", got, want)
	}
	if got := sub("rp-c", "https://other.example.com/a.json"); got == want {
		t.Errorf("another host shares the sub %v", got)
	}
}

// TestScenario_FAPI_V1_013_SignedRequestNeedsASignedResponse pushes a signed
// request object under the profile that signs responses.
//
// Spec: FAPI 2.0 Message Signing §5.4.
func TestScenario_FAPI_V1_013_SignedRequestNeedsASignedResponse(t *testing.T) {
	t.Parallel()
	f := newPrivateKeyJWTFixture(t, op.WithProfile(profile.FAPI2MessageSigning), op.WithFeature(feature.DPoP),
		op.WithDPoPNonceSource(stubCIBADPoPNonceSource{}))
	for mode, accepted := range map[string]bool{"": false, "query": false, "form_post": false, "jwt": true, "query.jwt": true} {
		claims := f.happyRequestObjectClaims()
		if mode != "" {
			claims["response_mode"] = mode
		}
		resp := f.parPost(t, url.Values{"client_id": {f.clientID}, "request": {f.signES256(t, requestObjectTyp, claims)}})
		body := scenariokit.DecodeJSON(t, resp)
		_ = resp.Body.Close()
		if (resp.StatusCode == http.StatusCreated) != accepted || !accepted && body["error"] != "unsupported_response_mode" {
			t.Errorf("response_mode %q: %d %v, want accepted = %t", mode, resp.StatusCode, body, accepted)
		}
	}
}
