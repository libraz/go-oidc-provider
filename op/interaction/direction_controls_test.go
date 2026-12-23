package interaction_test

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/interaction"
)

// spoofedPayee is stored as "ACME", a control, "knab"; a browser that obeys the
// control shows "ACMEbank".
const spoofedPayee = "ACME\u202Eknab"

func directionControlConsent() interaction.Prompt {
	return interaction.Prompt{
		Type: "consent.scope",
		Data: interaction.ConsentScopePromptData{
			Client: interaction.ClientView{
				ClientID:             "c\u2067",
				Name:                 "Shop\u202E\u2066 \u200Eא\u200F\u061C",
				MetadataDocumentHost: "doc\u202D.example",
				RedirectHost:         "rp\u2069.example",
			},
			Scopes: []interaction.ConsentScope{{Name: "crm", Description: "Read\u202Ecrm"}},
			Claims: []string{"ten\u202Eant"},
			AuthorizationDetails: []map[string]any{{
				"type":       "pay\u202B",
				"payee":      spoofedPayee,
				"to\u202Eof": map[string]any{"iban": []any{"\u2068DE"}},
			}},
		},
		StateRef: "ref",
	}
}

func assertNoDirectionControls(t *testing.T, page string) {
	t.Helper()
	for _, r := range page {
		if r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 {
			t.Fatalf("page carries a raw %U:\n%+q", r, page)
		}
	}
}

// TestHTMLDriver_ConsentShowsDirectionControls pins that a client cannot
// reorder what the user reads before approving.
func TestHTMLDriver_ConsentShowsDirectionControls(t *testing.T) {
	t.Parallel()

	for name, driver := range map[string]interaction.HTMLDriver{
		"built-in English": {},
		"catalogue":        {Translator: seedTranslator(t)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			prompt := directionControlConsent()
			prompt.Locale = "en"
			rec := httptest.NewRecorder()
			if err := driver.Render(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/interaction/u", nil), prompt); err != nil {
				t.Fatalf("Render: %v", err)
			}
			page := rec.Body.String()
			assertNoDirectionControls(t, page)
			for _, want := range []string{
				"Shop\uFFFD\uFFFD \u200Eא\u200F\u061C", "doc\uFFFD.example", "rp\uFFFD.example",
				"<li>crm - Read\uFFFDcrm</li>", "<h2>pay\uFFFD</h2>", `ACME\u202Eknab`, `to\u202Eof`, `\u2068DE`,
			} {
				if !strings.Contains(page, want) {
					t.Errorf("page does not show %+q:\n%s", want, page)
				}
			}
		})
	}
}

func TestTemplateOverlay_ConsentDataShowsDirectionControls(t *testing.T) {
	t.Parallel()

	tmpl := template.Must(template.New("consent").Parse(
		`{{.Client.ClientID}} {{.Client.Name}} {{.Client.MetadataDocumentHost}} {{.Client.RedirectHost}}` +
			`{{range .Scopes}}<p>{{.Description}}</p>{{end}}{{range .Claims}}<li>{{.}}</li>{{end}}` +
			`{{range .AuthorizationDetails}}{{range $name, $value := .}}<dt>{{$name}}</dt><dd>{{$value}}</dd>{{end}}{{end}}`,
	))
	prompt := directionControlConsent()
	rec := httptest.NewRecorder()
	driver := interaction.TemplateOverlayDriver{Inner: interaction.HTMLDriver{}, ConsentTemplate: tmpl}
	if err := driver.Render(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/interaction/u", nil), prompt); err != nil {
		t.Fatalf("Render: %v", err)
	}
	assertNoDirectionControls(t, rec.Body.String())
	for _, want := range []string{"ACME\uFFFDknab", "<li>ten\uFFFDant</li>", "<p>Read\uFFFDcrm</p>"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("page does not show %+q:\n%+q", want, rec.Body.String())
		}
	}
	data := prompt.Data.(interaction.ConsentScopePromptData)
	if got := data.AuthorizationDetails[0]["payee"]; got != spoofedPayee {
		t.Errorf("prompt data payee = %+q after rendering, want it unchanged", got)
	}
	if got := data.Scopes[0].Description; got != "Read\u202Ecrm" {
		t.Errorf("prompt data description = %+q after rendering, want it unchanged", got)
	}
}

// TestChooser_AccountLabelShowsDirectionControls covers the name of an
// account, which its user may have chosen.
func TestChooser_AccountLabelShowsDirectionControls(t *testing.T) {
	t.Parallel()

	for name, driver := range map[string]interaction.Driver{
		"built-in": interaction.HTMLDriver{},
		"template": interaction.TemplateOverlayDriver{Inner: interaction.HTMLDriver{}, ChooserTemplate: template.Must(
			template.New("chooser").Parse(`{{range .Accounts}}{{if .DisplayName}}{{.DisplayName}}{{else}}{{.Subject}}{{end}}{{end}}`),
		)},
	} {
		data := interaction.ChooserPromptData{Accounts: []interaction.ChooserAccount{
			{SessionID: "s", Subject: "u", DisplayName: "Al\u202Eice"}, {SessionID: "t", Subject: "us\u2066er"},
		}}
		rec := httptest.NewRecorder()
		if err := driver.Render(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/interaction/u", nil),
			interaction.Prompt{Type: interaction.PromptTypeChooser, StateRef: "ref", Data: data}); err != nil {
			t.Fatalf("%s: Render: %v", name, err)
		}
		if page := rec.Body.String(); !strings.Contains(page, "Al\uFFFDice") || !strings.Contains(page, "us\uFFFDer") {
			t.Errorf("%s: page = %+q", name, page)
		}
		if data.Accounts[0].DisplayName != "Al\u202Eice" || data.Accounts[1].Subject != "us\u2066er" {
			t.Errorf("%s: prompt data changed: %+q", name, data.Accounts)
		}
	}
}

func TestHTMLDriver_LoginTextShowsDirectionControls(t *testing.T) {
	t.Parallel()

	page := renderToString(t, interaction.Prompt{
		Type: "auth.email_otp.verify", StateRef: "ref", Data: interaction.EmailOTPVerifyPromptData{MaskedEmail: "\u202E***@e***"},
	})
	if !strings.Contains(page, "Code sent to \uFFFD***@e***.") {
		t.Errorf("page does not show the address: %+q", page)
	}
}

func TestHTMLDriver_LoginHintShowsDirectionControls(t *testing.T) {
	t.Parallel()

	page := renderToString(t, interaction.Prompt{
		Type: "auth.password", StateRef: "ref",
		Data: interaction.PasswordPromptData{UsernameHint: "a\u202Eb"},
	})
	if !strings.Contains(page, "<p>Hint: a\uFFFDb</p>") {
		t.Errorf("page does not show the hint: %+q", page)
	}
}

// TestTemplateOverlay_LoginDataShowsDirectionControls covers the texts of the
// built-in steps in an embedder's template, which cannot replace them itself.
func TestTemplateOverlay_LoginDataShowsDirectionControls(t *testing.T) {
	t.Parallel()

	for member, data := range map[string]interaction.PromptData{
		"UsernameHint": interaction.PasswordPromptData{UsernameHint: "a\u202Eb"},
		"MaskedEmail":  interaction.EmailOTPVerifyPromptData{MaskedEmail: "a\u202Eb"},
		"Provider":     interaction.CaptchaPromptData{Provider: "a\u202Eb"},
	} {
		prompt := interaction.Prompt{Type: "auth", StateRef: "ref", Data: data}
		rec := httptest.NewRecorder()
		driver := interaction.TemplateOverlayDriver{
			Inner:         interaction.HTMLDriver{},
			LoginTemplate: template.Must(template.New("login").Parse(`{{with .Data}}{{.` + member + `}}{{end}}`)),
		}
		if err := driver.Render(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/interaction/u", nil), prompt); err != nil {
			t.Fatalf("%s: Render: %v", member, err)
		}
		if got := rec.Body.String(); got != "a\uFFFDb" {
			t.Errorf("%s: page = %+q", member, got)
		}
		if prompt.Data != data {
			t.Errorf("%s: prompt data changed: %+q", member, prompt.Data)
		}
	}
}

// TestHTMLDriver_LockedUsernameWithDirectionControls pins that the page does
// not fix a username it cannot show as it is: the user types it.
func TestHTMLDriver_LockedUsernameWithDirectionControls(t *testing.T) {
	t.Parallel()

	page := renderToString(t, interaction.Prompt{
		Type: "auth.password", StateRef: "ref",
		Data:   interaction.PasswordPromptData{UsernameHint: "a\u202Eb", IDTokenHintSub: "sub", IDTokenHintLocked: true},
		Inputs: []interaction.FieldSpec{{Name: "username", Kind: interaction.FieldText, Required: true}},
	})
	assertNoDirectionControls(t, page)
	if strings.Contains(page, "readonly") || !strings.Contains(page, `<input name="username" type="text" required>`) {
		t.Errorf("page fixes the username: %+q", page)
	}
}

// TestHTMLDriver_ErrorPageShowsDirectionControls pins the visible text; the
// data attribute a script reads keeps the true value.
func TestHTMLDriver_ErrorPageShowsDirectionControls(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	if err := (interaction.HTMLDriver{}).RenderError(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth", nil),
		interaction.ErrorPrompt{Code: "invalid_request", Description: "bad a\u202Eb"}); err != nil {
		t.Fatalf("RenderError: %v", err)
	}
	page := rec.Body.String()
	if !strings.Contains(page, "<p>bad a\uFFFDb</p>") || !strings.Contains(page, "data-description=\"bad a\u202Eb\"") {
		t.Errorf("error page = %+q", page)
	}
}

// TestJSONDriver_KeepsDirectionControls pins that an embedder's own front end
// receives the value the client sent.
func TestJSONDriver_KeepsDirectionControls(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	if err := (interaction.JSONDriver{}).Render(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/interaction/u", nil), directionControlConsent()); err != nil {
		t.Fatalf("Render: %v", err)
	}
	var got struct {
		Data struct {
			Details []map[string]any `json:"authorization_details"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.Data.Details) != 1 || got.Data.Details[0]["payee"] != spoofedPayee {
		t.Errorf("payee = %+q, want %+q", got.Data.Details, spoofedPayee)
	}
}

// TestDisplayText pins the replaced set, the marks that stay, and that HTML is
// left to the caller.
func TestDisplayText(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"\u202Aa\u202Bb\u202Cc\u202Dd\u202E": "\uFFFDa\uFFFDb\uFFFDc\uFFFDd\uFFFD",
		"\u2066a\u2067b\u2068c\u2069":        "\uFFFDa\uFFFDb\uFFFDc\uFFFD",
		"\u200Eא\u200F\u061C":                "\u200Eא\u200F\u061C",
		"<b>&":                               "<b>&",
		"":                                   "",
	} {
		if got := interaction.DisplayText(in); got != want {
			t.Errorf("DisplayText(%+q) = %+q, want %+q", in, got, want)
		}
	}
}
