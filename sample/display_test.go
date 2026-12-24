//go:build example

package main

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/interaction"
)

// TestPagesShowForeignTextWithoutDirectionControls pins the two places where
// text the member did not write reaches a page: the client on the consent
// screen and the error a redirect carries.
func TestPagesShowForeignTextWithoutDirectionControls(t *testing.T) {
	t.Parallel()
	const sent, shown = "ACME\u202Eknab", "ACME\uFFFDknab"

	driver, err := newAppDriver()
	if err != nil {
		t.Fatalf("newAppDriver: %v", err)
	}
	for name, client := range map[string]interaction.ClientView{
		"name": {Name: sent, ClientID: "rp"}, "client_id": {ClientID: sent},
	} {
		rec := httptest.NewRecorder()
		if err := driver.Render(rec, nil, interaction.Prompt{
			Type: interaction.PromptTypeConsentScope, Data: interaction.ConsentScopePromptData{Client: client},
		}); err != nil {
			t.Fatalf("%s: Render: %v", name, err)
		}
		requireShown(t, name, rec.Body.String(), sent, shown)
	}

	rp, issuer := newTestRelyingParty(t)
	rec := runCallback(t, rp, url.Values{"iss": {issuer}, "error": {sent}})
	requireShown(t, "error", rec.Body.String(), sent, shown)
}

// TestConsentPageNamesTheRequestedClaims covers the claims that approving
// grants along with the scopes.
func TestConsentPageNamesTheRequestedClaims(t *testing.T) {
	t.Parallel()

	driver, err := newAppDriver()
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if err := driver.Render(rec, nil, interaction.Prompt{
		Type: interaction.PromptTypeConsentScope,
		Data: interaction.ConsentScopePromptData{
			Client: interaction.ClientView{ClientID: "rp"},
			Claims: []string{"phone_number", "a\u202eb"},
		},
	}); err != nil {
		t.Fatalf("Render: %v", err)
	}
	requireShown(t, "claim", rec.Body.String(), "a\u202eb", "a\ufffdb")
	if !strings.Contains(rec.Body.String(), "<li>phone_number</li>") {
		t.Errorf("the page does not name the claim:\n%s", rec.Body.String())
	}
}

func requireShown(t *testing.T, name, page, sent, shown string) {
	t.Helper()
	if strings.Contains(page, sent) || !strings.Contains(page, shown) {
		t.Errorf("%s: the page does not show %q in place of %q:\n%s", name, shown, sent, page)
	}
}
