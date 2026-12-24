package scenarios_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// claimsConsentDriver answers the consent step with the scopes of approve and
// keeps the claims and the built-in page of every consent step it was given.
type claimsConsentDriver struct {
	interaction.JSONDriver

	mu      sync.Mutex
	approve string // empty approves what the test browser submits
	listed  [][]string
	page    string
}

func (d *claimsConsentDriver) Render(w http.ResponseWriter, r *http.Request, p interaction.Prompt) error {
	if p.Type == interaction.PromptTypeConsentScope {
		raw, err := json.Marshal(p.Data)
		if err != nil {
			return err
		}
		var data struct {
			Claims []string `json:"claims"`
		}
		if err := json.Unmarshal(raw, &data); err != nil {
			return err
		}
		rec := httptest.NewRecorder()
		if err := (interaction.HTMLDriver{}).Render(rec, r, p); err != nil {
			return err
		}
		d.mu.Lock()
		d.listed, d.page = append(d.listed, data.Claims), rec.Body.String()
		d.mu.Unlock()
	}
	return d.JSONDriver.Render(w, r, p)
}

func (d *claimsConsentDriver) ParseSubmission(r *http.Request) (interaction.FormSubmission, error) {
	sub, err := d.JSONDriver.ParseSubmission(r)
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, consent := sub.Values[interaction.ConsentApprovedScopesField]; consent && d.approve != "" {
		sub.Values[interaction.ConsentApprovedScopesField] = d.approve
	}
	return sub, err
}

// claimsConsentFixture is one browser at one client.
type claimsConsentFixture struct {
	tk      *testkit.Provider
	rp      *store.Client
	secret  string
	driver  *claimsConsentDriver
	browser *http.Client
}

func newClaimsConsentFixture(t *testing.T, opts ...op.Option) *claimsConsentFixture {
	t.Helper()
	f := &claimsConsentFixture{driver: &claimsConsentDriver{}}
	f.tk = testkit.NewProvider(t, testkit.WithOptions(append(opts,
		op.WithUI(op.DriverUI{Driver: f.driver}),
		op.WithScope(op.Scope{Name: "crm", Claims: []string{"tier"}, AllowedClients: []string{"another-rp"}}),
	)...))
	f.rp, f.secret = clRegisterRP(t, f.tk, "rp-claims-consent")
	f.tk.Store.PutUser(t.Context(), &store.User{Subject: scenariokit.DefaultSubject, Claims: map[string]any{
		"email": "alice@example.com", "email#work": "alice@corp.example", "name": "Alice",
		"phone_number": "+1-555-0101", "tier": "gold", "tenant": "t-1", "approved": "yes",
	}})
	f.browser = newBCLBrowser(t, f.tk)
	return f
}

// claimsMembers asks for names in the ID Token and at /userinfo.
func claimsMembers(names ...string) url.Values {
	members := map[string]any{}
	for _, name := range names {
		members[name] = nil
	}
	raw, _ := json.Marshal(map[string]any{"id_token": members, "userinfo": members})
	return url.Values{"claims": {string(raw)}}
}

func silently(v url.Values) url.Values {
	v.Set("prompt", "none")
	return v
}

// authorize runs one code flow and redeems the code.
func (f *claimsConsentFixture) authorize(t *testing.T, scope string, extra url.Values) scenariokit.TokenResponse {
	t.Helper()
	pkce := scenariokit.NewPKCEPair("")
	flow := scenariokit.RunCodeFlowWithClient(t, f.tk, f.browser, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: f.rp.ID, RedirectURI: f.rp.RedirectURIs[0], Scope: scope, PKCE: pkce, Extra: extra,
	})
	if flow.Code == "" {
		t.Fatalf("no code: error=%q %q", flow.Error, flow.ErrorDesc)
	}
	tok := scenariokit.ExchangeCode(t, f.tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: f.rp.RedirectURIs[0], Verifier: pkce.Verifier, ClientID: f.rp.ID, ClientSecret: f.secret,
	})
	if tok.StatusCode != http.StatusOK {
		t.Fatalf("/token status=%d body=%v", tok.StatusCode, tok.Raw)
	}
	return tok
}

// requireClaims checks that the ID Token and /userinfo hold exactly want of
// the user's claims.
func (f *claimsConsentFixture) requireClaims(t *testing.T, step string, tok scenariokit.TokenResponse, want ...string) {
	t.Helper()
	_, _, info := callUserinfo(t, f.tk, tok.AccessToken)
	for where, claims := range map[string]map[string]any{"id_token": scenariokit.DecodeJWSClaims(t, tok.IDToken), "userinfo": info} {
		for _, name := range []string{"email", "email#work", "name", "phone_number", "tier", "tenant", "approved"} {
			if _, got := claims[name]; got != slices.Contains(want, name) {
				t.Errorf("%s, %s: %s released = %t, want %t", step, where, name, got, !got)
			}
		}
	}
}

// requireListed checks how many consent pages were shown so far and which
// claims the last one listed.
func (f *claimsConsentFixture) requireListed(t *testing.T, step string, pages int, want ...string) {
	t.Helper()
	f.driver.mu.Lock()
	defer f.driver.mu.Unlock()
	if len(f.driver.listed) != pages {
		t.Errorf("%s: %d consent pages so far, want %d", step, len(f.driver.listed), pages)
		return
	}
	if got := f.driver.listed[pages-1]; !slices.Equal(got, want) {
		t.Errorf("%s: page listed %q, want %q", step, got, want)
	}
	for _, name := range want {
		if !strings.Contains(f.driver.page, "<li>"+name+"</li>") {
			t.Errorf("%s: the built-in page does not show %q", step, name)
		}
	}
}

// TestScenario_CL_72_RefusedClaimStaysRefused walks the ways a client can ask
// again for a claim whose scope the user refused.
//
// Spec: OIDC Core 1.0 §5.5.
func TestScenario_CL_72_RefusedClaimStaysRefused(t *testing.T) {
	t.Parallel()
	f := newClaimsConsentFixture(t)
	f.driver.approve = "openid"

	tok := f.authorize(t, "openid email", claimsMembers("email"))
	f.requireListed(t, "scope refused", 1) // the scope row stands for the claim
	f.requireClaims(t, "scope refused", tok)

	tok = f.authorize(t, "openid", silently(claimsMembers("email")))
	f.requireListed(t, "asked by name silently", 1)
	f.requireClaims(t, "asked by name silently", tok)

	tok = f.authorize(t, "openid", claimsMembers("email", "email#work"))
	f.requireListed(t, "asked by name", 2, "email", "email#work")
	f.requireClaims(t, "asked by name", tok, "email", "email#work")

	tok = f.authorize(t, "openid", silently(claimsMembers("email", "name")))
	f.requireListed(t, "approved by name", 2, "email", "email#work")
	f.requireClaims(t, "approved by name", tok, "email")

	// The page asks about the scope again; refusing it takes back the claim.
	f.requireClaims(t, "scope refused again", f.authorize(t, "openid email", claimsMembers("email")))
	f.requireClaims(t, "silently after that", f.authorize(t, "openid", silently(claimsMembers("email"))))
}

// TestScenario_CL_72_MatchingValueNeedsConsent asks for claims by a value they
// have. The match alone releases nothing: the user approves the claim first.
//
// Spec: OIDC Core 1.0 §5.5, §5.5.1.
func TestScenario_CL_72_MatchingValueNeedsConsent(t *testing.T) {
	t.Parallel()
	f := newClaimsConsentFixture(t)
	f.tk.Store.PutUser(t.Context(), &store.User{Subject: scenariokit.DefaultSubject, Claims: map[string]any{
		"tenant": []string{"t-1"}, "approved": json.RawMessage(`{"b":1.0,"a":true}`),
	}})
	f.authorize(t, "openid", nil)
	request := func() url.Values {
		members := `{"tenant":{"value":["t-1"]},"approved":{"values":["no",{"a":true,"b":1}]}}`
		return url.Values{"claims": {`{"id_token":` + members + `,"userinfo":` + members + `}`}}
	}

	f.requireClaims(t, "not approved", f.authorize(t, "openid", silently(request())))
	f.requireClaims(t, "approved", f.authorize(t, "openid", request()), "tenant", "approved")
	f.requireListed(t, "approved", 2, "approved", "tenant")
}

// TestScenario_CL_73_ClaimsShownAndApprovedByName checks what the consent page
// lists and that a claim new to the grant asks again. The answers carry
// approved_scopes alone, so a front end that does not show the claims approves
// them as well.
//
// Spec: OIDC Core 1.0 §5.5.
func TestScenario_CL_73_ClaimsShownAndApprovedByName(t *testing.T) {
	t.Parallel()
	f := newClaimsConsentFixture(t)

	// The OP issues sub itself and the email scope row stands for email.
	tok := f.authorize(t, "openid email", claimsMembers("tenant", "sub", "email"))
	f.requireListed(t, "first request", 1, "tenant")
	f.requireClaims(t, "first request", tok, "tenant", "email")

	f.requireClaims(t, "same request", f.authorize(t, "openid email", claimsMembers("tenant", "email")), "tenant", "email")
	f.requireListed(t, "same request", 1, "tenant")

	tok = f.authorize(t, "openid", claimsMembers("tenant", "name"))
	f.requireListed(t, "one claim more", 2, "name", "tenant")
	f.requireClaims(t, "one claim more", tok, "name", "tenant")
}

// TestScenario_CL_73_ShownWhenAnExtensionAnswersForScopes has an extension
// answer the scope question; the built-in page still shows the claims.
//
// Spec: OIDC Core 1.0 §5.5.
func TestScenario_CL_73_ShownWhenAnExtensionAnswersForScopes(t *testing.T) {
	t.Parallel()
	for name, trigger := range map[string]op.InteractionTrigger{
		"before the page": op.TriggerAfterAuthn, "after the page": op.TriggerBeforeToken,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			extension := &scopeAnswer{trigger: trigger}
			extension.scopes.Store([]string{"openid"})
			f := newClaimsConsentFixture(t, op.WithInteractions(extension))
			f.driver.approve = "openid"
			tok := f.authorize(t, "openid email", claimsMembers("tenant", "email"))
			f.requireListed(t, name, 1, "tenant")
			f.requireClaims(t, name, tok, "tenant")
		})
	}
}

// TestScenario_CL_74_ClientMustBeAllowedTheScopeOfTheClaim asks for claims of
// scopes the client may not request, and for one that no scope carries.
//
// Spec: OIDC Core 1.0 §5.5.
func TestScenario_CL_74_ClientMustBeAllowedTheScopeOfTheClaim(t *testing.T) {
	t.Parallel()
	f := newClaimsConsentFixture(t)
	ask := func() url.Values { return claimsMembers("email", "phone_number", "tier", "tenant") }

	tok := f.authorize(t, "openid", ask())
	f.requireListed(t, "registered for email", 1, "email", "tenant")
	f.requireClaims(t, "registered for email", tok, "email", "tenant")

	f.rp.Scopes = []string{"openid"}
	if err := f.tk.Store.UpdateClient(t.Context(), f.rp); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	_, _, info := callUserinfo(t, f.tk, tok.AccessToken)
	if _, got := info["email"]; got || info["tenant"] != "t-1" {
		t.Errorf("userinfo after the registration was narrowed = %v, want tenant without email", info)
	}
	refreshed := postRefreshToken(t, f.tk, tok.RefreshToken, f.rp.ID, f.secret)
	if refreshed.StatusCode != http.StatusOK {
		t.Fatalf("refresh status=%d body=%v", refreshed.StatusCode, refreshed.Raw)
	}
	f.requireClaims(t, "refreshed after the narrowing", refreshed, "tenant")
}

// TestScenario_CL_75_GrantWithoutClaimConsent serves a grant written before
// claims were part of the consent.
//
// Spec: OIDC Core 1.0 §5.5.
func TestScenario_CL_75_GrantWithoutClaimConsent(t *testing.T) {
	t.Parallel()
	f := newClaimsConsentFixture(t)
	old := f.authorize(t, "openid email", claimsMembers("email", "name"))
	f.requireClaims(t, "before", old, "email", "name")

	g, err := f.tk.Store.Grants().FindBySubjectClient(t.Context(), scenariokit.DefaultSubject, f.rp.ID)
	if err != nil {
		t.Fatalf("FindBySubjectClient: %v", err)
	}
	g.Claims = map[string]any{"request": g.Claims["request"]}
	if err := f.tk.Store.Grants().Save(t.Context(), g); err != nil {
		t.Fatalf("Save: %v", err)
	}

	refreshed := postRefreshToken(t, f.tk, old.RefreshToken, f.rp.ID, f.secret)
	f.requireClaims(t, "live refresh chain", refreshed, "email")
	f.requireClaims(t, "silently", f.authorize(t, "openid email", silently(claimsMembers("email", "name"))), "email")
	f.requireClaims(t, "asked", f.authorize(t, "openid email", claimsMembers("email", "name")), "email", "name")
	f.requireListed(t, "asked", 2, "name")
	f.requireClaims(t, "asked once", f.authorize(t, "openid email", silently(claimsMembers("email", "name"))), "email", "name")
}

// TestScenario_CL_76_ConsentIsNotForgedThroughTheRequest names claims after
// the members the grant record uses.
//
// Spec: OIDC Core 1.0 §5.5.
func TestScenario_CL_76_ConsentIsNotForgedThroughTheRequest(t *testing.T) {
	t.Parallel()
	f := newClaimsConsentFixture(t)
	f.authorize(t, "openid", nil)
	forged := url.Values{"claims": {`{"approved":["email","name"],"request":{"id_token":{"email":null}},` +
		`"id_token":{"approved":{"value":["email","name"]},"request":null},"userinfo":{"approved":null}}`}}
	f.requireClaims(t, "silently", f.authorize(t, "openid", silently(forged)))

	forged.Del("prompt")
	tok := f.authorize(t, "openid", forged)
	f.requireListed(t, "asked", 2, "approved", "request")
	_, _, info := callUserinfo(t, f.tk, tok.AccessToken)
	if info["approved"] != "yes" {
		t.Errorf("userinfo = %v, want the claim named approved", info)
	}
	f.requireClaims(t, "silently after the approval", f.authorize(t, "openid", silently(claimsMembers("email", "name"))))
}

// TestScenario_CL_77_FirstPartySkipCoversClaims checks that a request whose
// scopes skip the consent page skips it for its claims as well.
//
// Spec: implementation contract.
func TestScenario_CL_77_FirstPartySkipCoversClaims(t *testing.T) {
	t.Parallel()
	const id, callback, secret = "rp-first-party", "https://rp.testkit.invalid/callback", "first-party-secret-of-32-bytes-or-more"
	hash, err := op.HashClientSecret(secret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	f := newClaimsConsentFixture(t,
		op.WithStaticClients(op.ConfidentialClient{
			ID: id, Secret: secret, RedirectURIs: []string{callback}, Scopes: []string{"openid", "email"},
		}),
		op.WithFirstPartyClients(id),
	)
	f.rp, f.secret = &store.Client{ID: id, RedirectURIs: []string{callback}, SecretHash: hash}, secret
	f.browser.Transport = sameOriginTransport{f.browser.Transport}

	f.requireClaims(t, "sign-in", f.authorize(t, "openid", claimsMembers("tenant", "phone_number")), "tenant")
	f.requireClaims(t, "silently", f.authorize(t, "openid", silently(claimsMembers("email"))), "email")
	f.driver.mu.Lock()
	defer f.driver.mu.Unlock()
	if len(f.driver.listed) != 0 {
		t.Errorf("%d consent pages, want none", len(f.driver.listed))
	}
}

// TestScenario_CL_78_WithdrawnScopeTakesItsClaimsBack approves a scope with a
// claim of it, then refuses the scope on a second consent page.
//
// Spec: OIDC Core 1.0 §5.5.
func TestScenario_CL_78_WithdrawnScopeTakesItsClaimsBack(t *testing.T) {
	t.Parallel()
	f := newClaimsConsentFixture(t)
	f.requireClaims(t, "approved", f.authorize(t, "openid email", claimsMembers("email")), "email")

	f.driver.approve = "openid"
	again := claimsMembers("email")
	again.Set("prompt", "consent")
	f.requireClaims(t, "refused", f.authorize(t, "openid email", again))
	g, err := f.tk.Store.Grants().FindBySubjectClient(t.Context(), scenariokit.DefaultSubject, f.rp.ID)
	if err != nil {
		t.Fatalf("FindBySubjectClient: %v", err)
	}
	if len(g.Claims) != 0 || !slices.Equal(g.Scope, []string{"openid"}) {
		t.Errorf("grant holds scope %q and claims %v after the refusal, want openid alone", g.Scope, g.Claims)
	}
	f.requireClaims(t, "by name silently", f.authorize(t, "openid", silently(claimsMembers("email"))))

	// Approved by name and withdrawn with the scope: a live token stops too.
	byName := f.authorize(t, "openid", claimsMembers("email"))
	f.requireClaims(t, "approved by name", byName, "email")
	f.authorize(t, "openid email", again)
	f.requireClaims(t, "live refresh chain", postRefreshToken(t, f.tk, byName.RefreshToken, f.rp.ID, f.secret))
	if _, _, info := callUserinfo(t, f.tk, byName.AccessToken); info["email"] != nil {
		t.Errorf("userinfo for the token issued before = %v, want no email", info)
	}
}

// TestScenario_CL_79_RefusedAnswerRecordsNoClaims answers a consent page that
// lists a claim without openid.
//
// Spec: OIDC Core 1.0 §3.1.2.1, §5.5.
func TestScenario_CL_79_RefusedAnswerRecordsNoClaims(t *testing.T) {
	t.Parallel()
	f := newClaimsConsentFixture(t)
	f.driver.approve = "email"
	params := scenariokit.AuthorizeParams{
		ClientID: f.rp.ID, RedirectURI: f.rp.RedirectURIs[0], Scope: "openid email",
		PKCE: scenariokit.NewPKCEPair(""), Extra: claimsMembers("tenant"),
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.tk.Server.URL+"/oidc/auth?"+params.Values().Encode(), http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	start, err := f.browser.Do(req)
	if err != nil {
		t.Fatalf("GET /authorize: %v", err)
	}
	defer start.Body.Close()
	answer := scenariokit.CompleteInteraction(t, f.browser, f.tk.Server.URL+start.Header.Get("Location"), f.tk.Issuer, scenariokit.DefaultSubject)
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusBadRequest {
		t.Errorf("answer without openid: status = %d, want 400", answer.StatusCode)
	}
	f.requireListed(t, "answer without openid", 1, "tenant")
	if g, err := f.tk.Store.Grants().FindBySubjectClient(t.Context(), scenariokit.DefaultSubject, f.rp.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("grant = %+v, err = %v; want none", g, err)
	}
}

// TestScenario_CL_83_GrantManagementAmendsClaimApprovals approves claims by
// name, then merges into the grant and replaces it. Access tokens issued before
// are read again after each step.
//
// Spec: OIDC Core 1.0 §5.5, Grant Management for OAuth 2.0.
func TestScenario_CL_83_GrantManagementAmendsClaimApprovals(t *testing.T) {
	t.Parallel()
	f := newClaimsConsentFixture(t, op.WithGrantManagement(op.GrantManagement{Actions: []op.GrantManagementAction{
		op.GrantActionCreate, op.GrantActionMerge, op.GrantActionReplace,
	}}))
	manage := func(action op.GrantManagementAction, grantID string, claims ...string) url.Values {
		v := url.Values{}
		if len(claims) > 0 {
			v = claimsMembers(claims...)
		}
		v.Set("grant_management_action", string(action))
		if grantID != "" {
			v.Set("grant_id", grantID)
		}
		return v
	}
	stillReleased := func(step string, tok scenariokit.TokenResponse, want ...string) {
		t.Helper()
		_, _, info := callUserinfo(t, f.tk, tok.AccessToken)
		for _, name := range []string{"email", "name", "tenant", "phone_number"} {
			if _, got := info[name]; got != slices.Contains(want, name) {
				t.Errorf("%s: %s released to the older token = %t, want %t", step, name, got, !got)
			}
		}
	}

	created := f.authorize(t, "openid", manage(op.GrantActionCreate, "", "email", "tenant"))
	f.requireClaims(t, "create", created, "email", "tenant")
	grantID, _ := created.Raw["grant_id"].(string)
	if grantID == "" {
		t.Fatalf("no grant_id in %v", created.Raw)
	}

	f.driver.approve = "openid" // refuses the email scope of the next page
	merged := f.authorize(t, "openid email", manage(op.GrantActionMerge, grantID, "email", "name"))
	f.requireClaims(t, "merge", merged, "name")
	stillReleased("merge", created, "tenant")

	f.authorize(t, "openid", manage(op.GrantActionMerge, grantID))
	stillReleased("merge without claims", created, "tenant")
	stillReleased("merge without claims", merged, "name")

	replaced := f.authorize(t, "openid", manage(op.GrantActionReplace, grantID, "name"))
	f.requireClaims(t, "replace", replaced, "name")
	stillReleased("replace", created)
	stillReleased("replace", merged, "name")

	f.authorize(t, "openid", manage(op.GrantActionReplace, grantID))
	stillReleased("replace without claims", replaced)
}

// sameOriginTransport marks every request as a same-origin navigation.
type sameOriginTransport struct{ next http.RoundTripper }

func (s sameOriginTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	next := s.next
	if next == nil {
		next = http.DefaultTransport
	}
	return next.RoundTrip(r)
}
