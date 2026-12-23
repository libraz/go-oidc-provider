package scenarios_test

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// refusingDriver answers the consent step with approved until it is told to
// pass the browser's answer on, and keeps the scopes the page was given.
type refusingDriver struct {
	interaction.JSONDriver
	approved string
	passOn   atomic.Bool
	shown    atomic.Value // []interaction.ConsentScope
}

func (d *refusingDriver) Render(w http.ResponseWriter, r *http.Request, p interaction.Prompt) error {
	if data, ok := p.Data.(interaction.ConsentScopePromptData); ok {
		d.shown.Store(data.Scopes)
	}
	return d.JSONDriver.Render(w, r, p)
}

func (d *refusingDriver) ParseSubmission(r *http.Request) (interaction.FormSubmission, error) {
	sub, err := d.JSONDriver.ParseSubmission(r)
	if _, consent := sub.Values[interaction.ConsentApprovedScopesField]; consent && !d.passOn.Load() {
		sub.Values[interaction.ConsentApprovedScopesField] = d.approved
	}
	return sub, err
}

// TestScenario_ITX_074_OpenIDCannotBeRefused refuses "openid" on the consent
// page of a request that asked for it, then approves it on the same page.
//
// Spec: OIDC Core 1.0 §3.1.2.1.
func TestScenario_ITX_074_OpenIDCannotBeRefused(t *testing.T) {
	t.Parallel()
	for name, approved := range map[string]string{"another scope approved": "profile", "nothing approved": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const id, callback = "rp-openid", "https://rp.testkit.invalid/callback"
			scopes := []string{"openid", "profile"}
			driver := &refusingDriver{approved: approved}
			tk := testkit.NewProvider(t, testkit.WithOptions(op.WithUI(op.DriverUI{Driver: driver})))
			tk.RegisterClient(t, testkit.ClientFixture{ID: id, PublicClient: true, RedirectURIs: []string{callback}, Scopes: scopes})
			browser := newBCLBrowser(t, tk)
			params := scenariokit.AuthorizeParams{
				ClientID: id, RedirectURI: callback, Scope: strings.Join(scopes, " "), PKCE: scenariokit.NewPKCEPair(""),
			}
			start, err := browser.Get(tk.Server.URL + "/oidc/auth?" + params.Values().Encode())
			if err != nil {
				t.Fatalf("GET /authorize: %v", err)
			}
			_ = start.Body.Close()
			page := tk.Server.URL + start.Header.Get("Location")

			refused := scenariokit.CompleteInteraction(t, browser, page, tk.Issuer, scenariokit.DefaultSubject)
			_ = refused.Body.Close()
			if refused.StatusCode != http.StatusBadRequest {
				t.Fatalf("refusal: status = %d (Location %q), want 400", refused.StatusCode, refused.Header.Get("Location"))
			}
			shown, _ := driver.shown.Load().([]interaction.ConsentScope)
			if len(shown) != 2 || !shown[0].Required || shown[1].Required {
				t.Errorf("consent data = %+v, want openid required and profile not", shown)
			}

			driver.passOn.Store(true)
			granted := scenariokit.CompleteInteraction(t, browser, page, tk.Issuer, scenariokit.DefaultSubject)
			_ = granted.Body.Close()
			if loc := granted.Header.Get("Location"); !strings.HasPrefix(loc, callback+"?code=") {
				t.Errorf("approval after a refusal: status = %d, Location = %q, want a code", granted.StatusCode, loc)
			}
		})
	}
}
