package scenarios_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

const crScope = "openid offline_access"

// crEnv is one signed-in browser and the tokens of its first authorization.
type crEnv struct {
	*sdCodeEnv
	browser *http.Client
	tok     scenariokit.TokenResponse
}

func newCREnv(t *testing.T) *crEnv {
	t.Helper()
	hash, err := op.HashClientSecret(sdSecret)
	if err != nil {
		t.Fatalf("HashClientSecret: %v", err)
	}
	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithTokenExchangeGrant(op.TokenExchangeGrant{Policy: txAllowAllPolicy{}}),
	))
	tk.RegisterClient(t, testkit.ClientFixture{
		ID: sdClientID, SecretHash: hash, RedirectURIs: []string{sdCallback},
		Scopes: []string{"openid", "profile", "offline_access"}, TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: []string{"authorization_code", "refresh_token", txGrantType},
		Resources:  []string{txTargetAud},
	})
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	e := &crEnv{sdCodeEnv: &sdCodeEnv{tk: tk}, browser: tk.HTTPClient(jar)}
	e.tok = e.exchange(t, e.consent(t, crScope), scenariokit.DefaultPKCEVerifier)
	if e.tok.StatusCode != http.StatusOK || e.tok.RefreshToken == "" || e.tok.IDToken == "" {
		t.Fatalf("first exchange: %d %v", e.tok.StatusCode, e.tok.Raw)
	}
	return e
}

// consent signs in, approves scope and returns the code.
func (e *crEnv) consent(t *testing.T, scope string) string {
	t.Helper()
	code := scenariokit.RunCodeFlowWithClient(t, e.tk, e.browser, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: sdClientID, RedirectURI: sdCallback, Scope: scope,
	}).Code
	if code == "" {
		t.Fatal("the authorization returned no code")
	}
	return code
}

// silent asks for a code with prompt=none and returns the error parameter.
func (e *crEnv) silent(t *testing.T) string {
	t.Helper()
	params := scenariokit.AuthorizeParams{
		ClientID: sdClientID, RedirectURI: sdCallback, Scope: crScope, Extra: url.Values{"prompt": {"none"}},
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		e.tk.Server.URL+"/oidc/auth?"+params.Values().Encode(), http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := e.browser.Do(req)
	if err != nil {
		t.Fatalf("GET /auth: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("GET /auth: status %d without a Location: %v", resp.StatusCode, err)
	}
	if loc.Query().Get("code") == "" && loc.Query().Get("error") == "" {
		t.Fatalf("GET /auth went to %s, want the client", loc)
	}
	return loc.Query().Get("error")
}

func (e *crEnv) grant(t *testing.T) *store.Grant {
	t.Helper()
	g, err := e.tk.Store.Grants().FindBySubjectClient(t.Context(), scenariokit.DefaultSubject, sdClientID)
	if err != nil {
		t.Fatalf("FindBySubjectClient: %v", err)
	}
	return g
}

// resetConsent clears the scopes of the grant, the way an embedder has the
// user asked again without ending the tokens.
func (e *crEnv) resetConsent(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	tx, err := e.tk.Store.BeginTx(ctx)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	g, err := tx.Grants().FindBySubjectClient(ctx, scenariokit.DefaultSubject, sdClientID)
	if err != nil {
		t.Fatalf("FindBySubjectClient: %v", err)
	}
	g.Scope = nil
	if err := tx.Grants().Save(ctx, g); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
}

func TestConsentReset_AsksAgainAndKeepsTheTokens(t *testing.T) {
	t.Parallel()
	e := newCREnv(t)
	before := e.grant(t)
	if got := e.silent(t); got != "" {
		t.Fatalf("prompt=none before the reset: error %q, want a code", got)
	}

	e.resetConsent(t)

	if got := e.silent(t); got != "consent_required" {
		t.Errorf("prompt=none after the reset: error %q, want consent_required", got)
	}
	status, body := sdRefresh(t, e.tk, e.tok.RefreshToken, sdClientID, sdSecret)
	if status != http.StatusOK || body["scope"] != crScope {
		t.Fatalf("refresh after the reset: %d %v, want 200 with scope %q", status, body, crScope)
	}

	e.consent(t, crScope)
	if after := e.grant(t); after.ID != before.ID || !slices.Contains(after.Scope, "offline_access") {
		t.Errorf("grant after the new consent = %s %v, want %s with the approved scopes", after.ID, after.Scope, before.ID)
	}
	next, _ := body["refresh_token"].(string)
	if status, body = sdRefresh(t, e.tk, next, sdClientID, sdSecret); status != http.StatusOK {
		t.Errorf("refresh after the new consent: %d %v, want 200", status, body)
	}
}

// An ID Token names no scopes, so its exchange takes those of the grant. An
// access token brings its own.
func TestConsentReset_ExchangeOfAnIDTokenWaitsForTheConsent(t *testing.T) {
	t.Parallel()
	e := newCREnv(t)
	exchange := func(token, kind string) (int, map[string]any) {
		return sdTokenPost(t, e.tk, url.Values{
			"grant_type": {txGrantType}, "subject_token": {token}, "subject_token_type": {kind},
			"audience": {txTargetAud},
		}, sdClientID, sdSecret)
	}
	const idToken = "urn:ietf:params:oauth:token-type:id_token" //nolint:gosec // RFC 8693 token type URN, not a credential.
	if status, body := exchange(e.tok.IDToken, idToken); status != http.StatusOK {
		t.Fatalf("exchange of the ID Token before the reset: %d %v", status, body)
	}

	e.resetConsent(t)

	if status, body := exchange(e.tok.IDToken, idToken); status != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Errorf("exchange of the ID Token after the reset: %d %v, want 400 invalid_scope", status, body)
	}
	if status, body := exchange(e.tok.AccessToken, txTokenTypeAT); status != http.StatusOK {
		t.Errorf("exchange of the access token after the reset: %d %v, want 200", status, body)
	}
	e.consent(t, crScope)
	if status, body := exchange(e.tok.IDToken, idToken); status != http.StatusOK {
		t.Errorf("exchange of the ID Token after the new consent: %d %v, want 200", status, body)
	}
}
