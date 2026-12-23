package op_test

import (
	"html/template"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// TestUIPolicies_RequireAScriptPolicy requires every page policy an
// embedder can declare to say which scripts may run. The same policy with
// default-src added is the control.
func TestUIPolicies_RequireAScriptPolicy(t *testing.T) {
	t.Parallel()

	tmpl := template.Must(template.New("p").Parse(
		`<form method="{{.SubmitMethod}}" action="{{.SubmitAction}}">{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}</form>`,
	))
	signedOut := template.Must(template.New("s").Parse(`{{.Title}}`))
	for name, option := range map[string]func(policy string) op.Option{
		"HTMLUI login": func(p string) op.Option {
			return op.WithUI(op.HTMLUI{Login: op.PageTemplate{Template: tmpl, ContentSecurityPolicy: p}})
		},
		"HTMLUI consent": func(p string) op.Option {
			return op.WithUI(op.HTMLUI{Consent: op.PageTemplate{Template: tmpl, ContentSecurityPolicy: p}})
		},
		"HTMLUI chooser": func(p string) op.Option {
			return op.WithUI(op.HTMLUI{Chooser: op.PageTemplate{Template: tmpl, ContentSecurityPolicy: p}})
		},
		"SPAUI": func(p string) op.Option {
			return op.WithUI(op.SPAUI{LoginMount: "/login", ContentSecurityPolicy: p})
		},
		"DriverUI overlay": func(p string) op.Option {
			return op.WithUI(op.DriverUI{Driver: interaction.TemplateOverlayDriver{
				Inner: interaction.HTMLDriver{}, ConsentTemplate: tmpl, ConsentCSP: p,
			}})
		},
		"LogoutUI": func(p string) op.Option {
			return op.WithLogoutUI(op.LogoutUI{ConfirmTemplate: tmpl, SignedOutTemplate: signedOut, ContentSecurityPolicy: p})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := op.New(append(validBaseOpts(t), option("style-src 'self'"))...)
			if err == nil || !strings.Contains(err.Error(), "without default-src or script-src") {
				t.Errorf("New with style-src only = %v, want the script-policy refusal", err)
			}
			if _, err := op.New(append(validBaseOpts(t), option("default-src 'none'; style-src 'self'"))...); err != nil {
				t.Errorf("New with default-src added: %v", err)
			}
		})
	}
}
