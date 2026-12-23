package scenarios_test

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// approvingDriver answers the consent step with approved, whatever the test
// browser submits.
type approvingDriver struct {
	interaction.JSONDriver
	approved string
}

func (d approvingDriver) ParseSubmission(r *http.Request) (interaction.FormSubmission, error) {
	sub, err := d.JSONDriver.ParseSubmission(r)
	if _, consent := sub.Values[interaction.ConsentApprovedScopesField]; consent {
		sub.Values[interaction.ConsentApprovedScopesField] = d.approved
	}
	return sub, err
}

// releasedAfterConsent asks for "openid profile email crm", approves only
// approved, and returns the claims of the ID Token and of /userinfo.
func releasedAfterConsent(t *testing.T, approved string, extra url.Values, opts ...op.Option) map[string]map[string]any {
	t.Helper()
	const id, callback = "rp-refused", "https://rp.testkit.invalid/callback"
	scopes := []string{"openid", "profile", "email", "crm"}
	tk := testkit.NewProvider(t, testkit.WithOptions(append(opts,
		op.WithUI(op.DriverUI{Driver: approvingDriver{approved: approved}}),
		op.WithScope(op.Scope{Name: "crm", Title: "CRM", Public: true, Claims: []string{"tier", "email_verified", "nick#ja", "name#fr"}}),
	)...))
	tk.Store.PutUser(t.Context(), &store.User{Subject: scenariokit.DefaultSubject, Claims: map[string]any{
		"email": "alice@example.com", "email#work": "alice@corp.example", "email_verified": true,
		"name": "Alice", "name#ja": "アリス", "name#fr": "Alix", "nick#ja": "アリ", "tier": "gold",
	}})
	tk.RegisterClient(t, testkit.ClientFixture{ID: id, PublicClient: true, RedirectURIs: []string{callback}, Scopes: scopes})
	pkce := scenariokit.NewPKCEPair("")
	flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: id, RedirectURI: callback, Scope: strings.Join(scopes, " "), PKCE: pkce, Extra: extra,
	})
	tok := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: callback, Verifier: pkce.Verifier, Extra: url.Values{"client_id": {id}},
	})
	if tok.Scope != approved {
		t.Fatalf("token scope = %q, want %q (token response %v)", tok.Scope, approved, tok.Raw)
	}
	_, _, info := callUserinfo(t, tk, tok.AccessToken)
	return map[string]map[string]any{"id_token": scenariokit.DecodeJWSClaims(t, tok.IDToken), "userinfo": info}
}

// requireReleased checks that released holds exactly want of the user's claims.
func requireReleased(t *testing.T, released map[string]map[string]any, want ...string) {
	t.Helper()
	for where, claims := range released {
		for _, name := range []string{"email", "email#work", "email_verified", "name", "name#fr", "name#ja", "nick#ja", "tier"} {
			if _, got := claims[name]; got != slices.Contains(want, name) {
				t.Errorf("%s: %s released = %t, want %t", where, name, got, !got)
			}
		}
	}
}

// TestScenario_CL_71_RejectedClaimsExcludedFromProjection asks for claims by
// name whose scope the user then refuses.
//
// Spec: OIDC Core 1.0 §5.5.
func TestScenario_CL_71_RejectedClaimsExcludedFromProjection(t *testing.T) {
	t.Parallel()
	const members = `{"email":{"essential":true},"email#work":null,"email_verified":null,"name":null,"name#fr":null,"name#ja":null,"nick#ja":null,"tier":null}`
	asked := url.Values{"claims": {`{"id_token":` + members + `,"userinfo":` + members + `}`}}
	for name, tc := range map[string]struct {
		approved string
		want     []string
	}{
		"all approved":       {"openid profile email crm", []string{"email", "email#work", "email_verified", "name", "name#fr", "name#ja", "nick#ja", "tier"}},
		"two scopes refused": {"openid profile", []string{"name", "name#fr", "name#ja"}},
		// crm releases email_verified as well, so that one stays.
		"claim of an approved scope too": {"openid profile crm", []string{"email_verified", "name", "name#fr", "name#ja", "nick#ja", "tier"}},
		// crm lists name#fr itself, whose base name profile releases.
		"base name of a refused scope":   {"openid crm", []string{"email_verified", "name#fr", "nick#ja", "tier"}},
		"every scope but openid refused": {"openid", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireReleased(t, releasedAfterConsent(t, tc.approved, asked), tc.want...)
		})
	}
}

// TestScenario_IDT_17_RejectedClaimsExcluded refuses a scope whose claims the
// OP is configured to put into the ID Token.
//
// Spec: OIDC Core 1.0 §5.4.
func TestScenario_IDT_17_RejectedClaimsExcluded(t *testing.T) {
	t.Parallel()
	requireReleased(t, releasedAfterConsent(t, "openid profile", nil, op.WithIDTokenScopeClaims("profile", "email")), "name")
}
