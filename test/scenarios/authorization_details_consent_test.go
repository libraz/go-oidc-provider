package scenarios_test

// Catalog: test/scenarios/catalog/authorization_details.yaml (RAR-NNN)
// Spec: RFC 9396 §3.1 (user consent).

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// rarWholeApproval is the built-in page's note on what an approval covers.
const rarWholeApproval = "Approving grants all of the following:"

// rarConsentRecorder serves the flow as JSON and records how each surface
// renders the consent prompt the OP handed it. The user it stands for
// approves only the openid scope.
type rarConsentRecorder struct {
	interaction.JSONDriver
	surfaces map[string]interaction.Driver

	mu    sync.Mutex
	pages map[string]string
}

func (d *rarConsentRecorder) Render(w http.ResponseWriter, r *http.Request, prompt interaction.Prompt) error {
	if prompt.Type == interaction.PromptTypeConsentScope {
		for name, surface := range d.surfaces {
			rec := httptest.NewRecorder()
			if err := surface.Render(rec, r, prompt); err != nil {
				return err
			}
			d.mu.Lock()
			d.pages[name] = rec.Body.String()
			d.mu.Unlock()
		}
	}
	return d.JSONDriver.Render(w, r, prompt)
}

func (d *rarConsentRecorder) ParseSubmission(r *http.Request) (interaction.FormSubmission, error) {
	sub, err := d.JSONDriver.ParseSubmission(r)
	if _, consent := sub.Values[interaction.ConsentApprovedScopesField]; consent {
		sub.Values[interaction.ConsentApprovedScopesField] = "openid"
	}
	return sub, err
}

// rarConsentPages runs a code flow whose request carries details (none when
// empty). It returns the consent prompt as each surface rendered it, and the
// token response the approval led to.
func rarConsentPages(t *testing.T, details string) (map[string]string, scenariokit.TokenResponse) {
	t.Helper()
	overlay := template.Must(template.New("consent").Parse(
		`{{range .AuthorizationDetails}}[{{.type}} {{.amount}}]{{end}}`,
	))
	rec := &rarConsentRecorder{pages: map[string]string{}, surfaces: map[string]interaction.Driver{
		"json":     interaction.JSONDriver{},
		"built-in": interaction.HTMLDriver{},
		"template": interaction.TemplateOverlayDriver{Inner: interaction.HTMLDriver{}, ConsentTemplate: overlay},
	}}
	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithUI(op.DriverUI{Driver: rec}), acceptAnyRARDetail()))
	tk.RegisterClient(t, testkit.ClientFixture{
		ID: rarClientID, PublicClient: true, RedirectURIs: []string{rarCallback}, Scopes: []string{"openid", "profile"},
	})
	pkce := scenariokit.NewPKCEPair("")
	params := scenariokit.AuthorizeParams{ClientID: rarClientID, RedirectURI: rarCallback, Scope: "openid profile", PKCE: pkce}
	if details != "" {
		params.Extra = url.Values{"authorization_details": {details}}
	}
	flow := scenariokit.RunCodeFlow(t, tk, scenariokit.DefaultSubject, params)
	if flow.Code == "" {
		t.Fatalf("authorize: %+v", flow)
	}
	tok := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: rarCallback, Verifier: pkce.Verifier,
		Extra: url.Values{"client_id": {rarClientID}},
	})
	if tok.StatusCode != http.StatusOK {
		t.Fatalf("/token status=%d body=%v", tok.StatusCode, tok.Raw)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.pages) != len(rec.surfaces) {
		t.Fatalf("consent was rendered on %d surfaces, want %d", len(rec.pages), len(rec.surfaces))
	}
	return rec.pages, tok
}

// TestScenario_RAR_034_ConsentPresentsAuthorizationDetails checks that the
// consent prompt shows every authorization_details element the grant will
// record, on each surface an embedder can serve it from. The elements are
// approved as a whole: declining a scope leaves none of them out, and the
// built-in page says so.
//
// Spec: RFC 9396 §3.1.
func TestScenario_RAR_034_ConsentPresentsAuthorizationDetails(t *testing.T) {
	t.Parallel()
	const details = `[{"type":"payment_initiation","amount":"123.45","payee":"<b id=x>ACME</b>"},` +
		`{"type":"payment_initiation","amount":"678.90","schedule":{"day":"every-friday"}}]`
	pages, tok := rarConsentPages(t, details)

	var prompt struct {
		Data struct {
			AuthorizationDetails []map[string]any `json:"authorization_details"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(pages["json"]), &prompt); err != nil {
		t.Fatalf("decode prompt: %v", err)
	}
	if got := prompt.Data.AuthorizationDetails; len(got) != 2 || got[0]["type"] != rarType || got[0]["amount"] != "123.45" ||
		got[0]["payee"] != "<b id=x>ACME</b>" || got[1]["amount"] != "678.90" {
		t.Errorf("prompt data authorization_details=%v want both requested elements", got)
	}
	for _, want := range []string{rarType, "123.45", "678.90", "every-friday", "ACME"} {
		if !strings.Contains(pages["built-in"], want) {
			t.Errorf("built-in consent page does not show %q", want)
		}
	}
	if strings.Contains(pages["built-in"], "<b id=x>") {
		t.Error("built-in consent page renders a member of the request as markup")
	}
	if got, want := pages["template"], "[payment_initiation 123.45][payment_initiation 678.90]"; got != want {
		t.Errorf("consent template rendered %q want %q", got, want)
	}

	if !strings.Contains(pages["built-in"], rarWholeApproval) {
		t.Errorf("built-in consent page does not say %q", rarWholeApproval)
	}
	if got := tok.Raw["scope"]; got != "openid" {
		t.Fatalf("granted scope=%v want the approved subset", got)
	}
	if got, _ := tok.Raw["authorization_details"].([]any); len(got) != 2 {
		t.Errorf("granted authorization_details=%v want both elements after a scope was declined", got)
	}

	plain, _ := rarConsentPages(t, "")
	if page := plain["built-in"]; strings.Contains(page, rarWholeApproval) || strings.Contains(page, rarType) {
		t.Error("consent page names a detail type the request did not carry")
	}
}
