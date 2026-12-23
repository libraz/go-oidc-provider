package authorizeendpoint_test

import (
	"context"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/cookie"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// clientLinkTemplate writes the client links outside an href, where
// html/template escapes but does not filter the scheme.
const clientLinkTemplate = `<!doctype html><html><body>
<p title="logo_url={{.Client.LogoURL}}|client_uri={{.Client.ClientURI}}|policy_uri={{.Client.PolicyURI}}|tos_uri={{.Client.TosURI}}|"></p>
</body></html>`

// setClientLinks writes the display URIs straight to the store, as an
// embedder that does not go through registration may.
func (f *e2eFlow) setClientLinks(t *testing.T, logo, client, policy, tos string) {
	t.Helper()
	rec := f.rp.Clone()
	rec.LogoURI, rec.ClientURI, rec.PolicyURI, rec.TosURI = logo, client, policy, tos
	if err := f.tk.Store.UpdateClient(context.Background(), rec); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
}

// consentLinksJSON returns the client links the JSON driver hands a SPA.
func (f *e2eFlow) consentLinksJSON(t *testing.T) map[string]string {
	t.Helper()
	resp, _ := f.submitSubject(t, f.interactionURL(f.authorize(t, f.values())), "user-links")
	defer resp.Body.Close()
	isConsent, envelope, err := testkit.IsConsentPrompt(resp)
	if err != nil || !isConsent {
		t.Fatalf("consent prompt not reached: err=%v envelope=%v", err, envelope)
	}
	data, _ := envelope["data"].(map[string]any)
	view, ok := data["client"].(map[string]any)
	if !ok {
		t.Fatalf("consent prompt carries no client view: %v", envelope)
	}
	out := map[string]string{}
	for _, name := range []string{"logo_url", "client_uri", "policy_uri", "tos_uri"} {
		if out[name], ok = view[name].(string); !ok {
			t.Fatalf("%s missing from the client view: %v", name, view)
		}
	}
	return out
}

// consentLinksHTML returns the client links a consent template receives.
func (f *e2eFlow) consentLinksHTML(t *testing.T) map[string]string {
	t.Helper()
	interactionURL := f.interactionURL(f.authorize(t, f.values()))
	step, err := newGet(interactionURL).Do(f.client)
	if err != nil {
		t.Fatalf("GET interaction: %v", err)
	}
	defer step.Body.Close()
	stepBody, err := io.ReadAll(step.Body)
	if err != nil {
		t.Fatalf("read interaction step: %v", err)
	}
	token := findCookie(step.Cookies(), cookie.CSRFProfile.Name)
	if token == nil {
		t.Fatal("csrf cookie missing from interaction step")
	}
	resp, err := doFormPost(context.Background(), f.client, interactionURL, f.tk.Issuer, url.Values{
		"state_ref":  {extractStateRef(t, string(stepBody))},
		"csrf_token": {token.Value},
		"subject":    {"user-links"},
	})
	if err != nil {
		t.Fatalf("POST subject: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("consent page: status=%d err=%v body=%s", resp.StatusCode, err, body)
	}
	out := map[string]string{}
	for _, name := range []string{"logo_url", "client_uri", "policy_uri", "tos_uri"} {
		_, rest, found := strings.Cut(string(body), name+"=")
		if !found {
			t.Fatalf("%s missing from the consent page: %s", name, body)
		}
		out[name], _, _ = strings.Cut(rest, "|")
	}
	return out
}

// TestConsent_ClientViewDropsScriptLinks checks that a script-capable or
// relative display URI in the client record, or one whose host a browser reads
// as another host, reaches neither a SPA nor a
// consent template, and that an ordinary one still does.
func TestConsent_ClientViewDropsScriptLinks(t *testing.T) {
	t.Parallel()

	tmpl := template.Must(template.New("consent").Parse(clientLinkTemplate))
	surfaces := map[string]struct {
		opts  []testkit.Option
		links func(*e2eFlow, *testing.T) map[string]string
	}{
		"json": {links: (*e2eFlow).consentLinksJSON},
		"html": {
			opts:  []testkit.Option{testkit.WithOptions(op.WithUI(op.HTMLUI{Consent: op.PageTemplate{Template: tmpl}}))},
			links: (*e2eFlow).consentLinksHTML,
		},
	}
	for surface, s := range surfaces {
		for _, raw := range []string{
			"javascript:alert(1)", "JavaScript:alert(1)", "java\nscript:alert(1)", " javascript:alert(1)",
			"data:text/html,x", "vbscript:msgbox(1)", "//rp.example.com/x", "/x",
			`https://rp.example.com\@other.example/x`, `https:\\other.example/x`, "https:///other.example/x", "https:other.example/x",
		} {
			t.Run(surface+"/"+raw, func(t *testing.T) {
				t.Parallel()
				f := newE2EFlow(t, "rp-links", s.opts...)
				f.setClientLinks(t, raw, raw, raw, raw)
				for name, got := range s.links(f, t) {
					if got != "" {
						t.Errorf("%s=%q want it dropped", name, got)
					}
				}
			})
		}
		t.Run(surface+"/ordinary", func(t *testing.T) {
			t.Parallel()
			f := newE2EFlow(t, "rp-links", s.opts...)
			want := map[string]string{
				"logo_url": "https://rp.example.com/logo.png", "client_uri": "https://rp.example.com",
				"policy_uri": "https://rp.example.com/policy", "tos_uri": "http://rp.example.com/tos",
			}
			f.setClientLinks(t, want["logo_url"], want["client_uri"], want["policy_uri"], want["tos_uri"])
			for name, got := range s.links(f, t) {
				if got != want[name] {
					t.Errorf("%s=%q want %q", name, got, want[name])
				}
			}
		})
	}
}
