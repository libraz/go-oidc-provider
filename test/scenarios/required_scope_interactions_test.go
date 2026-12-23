package scenarios_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// scopeAnswer is an extension that answers for consent, from its page or at
// once.
type scopeAnswer struct {
	trigger op.InteractionTrigger
	page    bool
	scopes  atomic.Value // []string
}

func (*scopeAnswer) Name() string                     { return "myorg.scope.answer" }
func (a *scopeAnswer) Trigger() op.InteractionTrigger { return a.trigger }

func (a *scopeAnswer) result() interaction.Step {
	scopes, _ := a.scopes.Load().([]string)
	return interaction.Step{Result: &interaction.Result{Scope: scopes}}
}

func (a *scopeAnswer) Begin(context.Context, op.BeginInput) (interaction.Step, error) {
	if a.page {
		return interaction.Step{Prompt: &interaction.Prompt{Type: "myorg.scope.answer"}}, nil
	}
	return a.result(), nil
}

func (a *scopeAnswer) Continue(context.Context, op.ContinueInput) (interaction.Step, error) {
	return a.result(), nil
}

// answerPage loads the extension's page and submits it.
func answerPage(t *testing.T, browser *http.Client, page, origin string) *http.Response {
	t.Helper()
	shown, err := browser.Get(page)
	if err != nil {
		t.Fatalf("GET interaction: %v", err)
	}
	defer shown.Body.Close()
	csrf := scenariokit.FindCookie(shown.Cookies(), "__Host-oidc_csrf")
	prompt := scenariokit.DecodeJSON(t, shown)
	if csrf == nil || prompt["type"] != "myorg.scope.answer" {
		t.Fatalf("GET interaction = %d %v, want the page of the extension", shown.StatusCode, prompt)
	}
	body, err := json.Marshal(map[string]any{"state_ref": prompt["state_ref"], "values": map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, page, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	req.Header.Set("X-CSRF-Token", csrf.Value)
	resp, err := browser.Do(req)
	if err != nil {
		t.Fatalf("POST interaction: %v", err)
	}
	return resp
}

// TestScenario_ITX_075_RequiredScopesHoldForEveryInteraction has an extension
// leave out a scope the user cannot refuse, then give an answer that keeps it.
//
// Spec: OIDC Core 1.0 §3.1.2.1.
func TestScenario_ITX_075_RequiredScopesHoldForEveryInteraction(t *testing.T) {
	t.Parallel()
	const id, callback = "rp-required", "https://rp.testkit.invalid/callback"
	answers := map[string][]string{
		"without openid":         {"profile", "terms"},
		"without a custom scope": {"openid", "profile"},
		"nothing":                {},
	}
	for where, trigger := range map[string]op.InteractionTrigger{
		"after authentication": op.TriggerAfterAuthn, "before the token": op.TriggerBeforeToken,
	} {
		for how, page := range map[string]bool{"from a page": true, "at once": false} {
			for what, answer := range answers {
				t.Run(where+"/"+how+"/"+what, func(t *testing.T) {
					t.Parallel()
					extension := &scopeAnswer{trigger: trigger, page: page}
					extension.scopes.Store(answer)
					tk := testkit.NewProvider(t, testkit.WithOptions(
						op.WithInteractions(extension), op.WithScope(op.Scope{Name: "terms", Required: true}),
					))
					scopes := []string{"openid", "profile", "terms"}
					tk.RegisterClient(t, testkit.ClientFixture{ID: id, PublicClient: true, RedirectURIs: []string{callback}, Scopes: scopes})
					browser := newBCLBrowser(t, tk)
					pkce := scenariokit.NewPKCEPair("")
					params := scenariokit.AuthorizeParams{ClientID: id, RedirectURI: callback, Scope: strings.Join(scopes, " "), PKCE: pkce}
					start, err := browser.Get(tk.Server.URL + "/oidc/auth?" + params.Values().Encode())
					if err != nil {
						t.Fatalf("GET /authorize: %v", err)
					}
					defer start.Body.Close()
					interactionURL := tk.Server.URL + start.Header.Get("Location")

					refused := scenariokit.CompleteInteraction(t, browser, interactionURL, tk.Issuer, scenariokit.DefaultSubject)
					defer refused.Body.Close()
					if page {
						refused = answerPage(t, browser, interactionURL, tk.Issuer)
						defer refused.Body.Close()
					}
					if refused.StatusCode != http.StatusBadRequest {
						t.Fatalf("answer %v: status = %d (Location %q), want 400", answer, refused.StatusCode, refused.Header.Get("Location"))
					}

					extension.scopes.Store([]string{"openid", "terms"})
					var granted *http.Response
					if page {
						granted = answerPage(t, browser, interactionURL, tk.Issuer)
					} else if granted, err = browser.Get(interactionURL); err != nil {
						t.Fatalf("GET interaction: %v", err)
					}
					defer granted.Body.Close()
					loc, err := url.Parse(granted.Header.Get("Location"))
					if err != nil || loc.Query().Get("code") == "" {
						body, _ := io.ReadAll(granted.Body)
						t.Fatalf("answer after a refusal: status = %d, Location = %q, body %s; want a code", granted.StatusCode, loc, body)
					}
					token := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
						Code: loc.Query().Get("code"), RedirectURI: callback, Verifier: pkce.Verifier, Extra: url.Values{"client_id": {id}},
					})
					if token.Scope != "openid terms" {
						t.Errorf("scope = %q, want %q", token.Scope, "openid terms")
					}
				})
			}
		}
	}
}
