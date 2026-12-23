//go:build browserverify

package browserverify

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"testing"

	"github.com/chromedp/chromedp"
)

// Approving the consent page grants every authorization_details element, so
// the SPA bundle has to show each one (RFC 9396 §3.1). Whether it does, and
// whether a value that holds markup stays text and a value or client name that
// holds a direction control is shown in its stored order, is decided by the
// bundle's script in the browser; the JSON prompt alone does not tell.
func TestSPAConsentShowsAuthorizationDetails(t *testing.T) {
	chrome := requireChrome(t)
	executedBrowserCases.Add(1)

	stop, _ := startExample(t, "../consentdetails")
	defer stop()
	waitForReady(t, defaultOPIssuer+"/.well-known/openid-configuration")
	waitForReady(t, defaultRPBase+"/")

	const (
		detailType = "payment_initiation"
		reference  = "INV\u202E-2291"
		shownRef   = `INV\u202E-2291`
		payee      = "<b id=injected>ACME</b>"
		// consentdetails registers the name with U+202E in that place.
		clientLine = "ACME\uFFFDknab is requesting access to:"
	)
	authorizeURL := defaultOPIssuer + "/oidc/auth?" + url.Values{
		"client_id":     {"demo-rp"},
		"response_type": {"code"},
		"redirect_uri":  {defaultRPBase + "/me"},
		"scope":         {"openid profile"},
		"state":         {"browserverify-state"},
		// A retry finds the first attempt's grant, which covers the request.
		"prompt":                {"consent"},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
		"authorization_details": {`[{"type":"` + detailType + `","reference":"` + reference + `","payee":"` + payee + `"}]`},
	}.Encode()

	drive := func() (page consentPage, granted string, err error) {
		ctx, cancel := newBrowserCtx(chrome)
		defer cancel()

		if page, err = openSPAConsent(ctx, authorizeURL); err != nil {
			return page, "", err
		}
		if err := spaSubmit(ctx); err != nil {
			return page, "", err
		}
		if err := waitURLContains(ctx, "/me"); err != nil {
			return page, "", err
		}
		granted, err = chromedp.Run(ctx, chromedp.Text(chromedp.CSS("body"), chromedp.NodeVisible))
		return page, granted, err
	}

	var page consentPage
	var granted string
	var err error
	for attempt := 1; attempt <= 2; attempt++ {
		if page, granted, err = drive(); err == nil {
			break
		}
		t.Logf("attempt %d/2 failed: %v", attempt, err)
	}
	if err != nil {
		t.Fatalf("browser walkthrough: %v", err)
	}

	for _, want := range []string{clientLine, "Approving grants all of the following:", shownRef, payee} {
		if !strings.Contains(page.Text, want) {
			t.Errorf("consent page does not show %q; got:\n%s", want, page.Text)
		}
	}
	if len(page.Headings) != 1 || page.Headings[0] != detailType {
		t.Errorf("consent page headings = %q, want the detail type %q", page.Headings, detailType)
	}
	if strings.Contains(page.Text, "\u202E") {
		t.Errorf("consent page shows a raw direction control:\n%+q", page.Text)
	}
	if page.Injected {
		t.Error("consent page turned markup inside a value into an element")
	}

	var details []map[string]any
	if err := json.Unmarshal([]byte(granted), &details); err != nil {
		t.Fatalf("decode the granted elements: %v; got:\n%s", err, granted)
	}
	if len(details) != 1 || details[0]["type"] != detailType || details[0]["reference"] != reference || details[0]["payee"] != payee {
		t.Errorf("granted elements = %v, want the requested one", details)
	}
}

// The page names the host the user is returned to. A direction control in it
// would make that host read as another one, so the bundle replaces it. The
// host does not exist, so the walk stops at the consent page.
func TestSPAConsentShowsRedirectHost(t *testing.T) {
	page := readSPAConsent(t, url.Values{
		"client_id":    {"https://rp.example/client"},
		"redirect_uri": {"https://ex%E2%80%AEample.invalid/cb"},
	})
	requireShown(t, page,
		"Client information published by: rp.example",
		"You will be returned to: ex\uFFFDample.invalid",
	)
}

// Approving the page also shares the claims asked for by name (OIDC Core 1.0
// §5.5) that no scope on it carries, so the bundle has to list each one.
func TestSPAConsentShowsClaims(t *testing.T) {
	page := readSPAConsent(t, url.Values{
		"client_id":    {"demo-rp"},
		"redirect_uri": {defaultRPBase + "/me"},
		"claims":       {`{"userinfo":{"tax_id":null,"a\u202Eb":null},"id_token":{"<b id=injected>":{"essential":true}}}`},
	})
	requireShown(t, page,
		"Approving also shares this information about you:",
		"tax_id", "a\uFFFDb", "<b id=injected>",
	)
	if page.Injected {
		t.Error("consent page turned markup inside a claim name into an element")
	}
}

// readSPAConsent opens the bundle's consent page for an authorization request
// with params at ../consentdetails.
func readSPAConsent(t *testing.T, params url.Values) consentPage {
	t.Helper()
	chrome := requireChrome(t)
	executedBrowserCases.Add(1)

	stop, _ := startExample(t, "../consentdetails")
	defer stop()
	waitForReady(t, defaultOPIssuer+"/.well-known/openid-configuration")

	query := url.Values{
		"response_type":         {"code"},
		"scope":                 {"openid profile"},
		"state":                 {"browserverify-state"},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
	}
	maps.Copy(query, params)

	drive := func() (consentPage, error) {
		ctx, cancel := newBrowserCtx(chrome)
		defer cancel()
		return openSPAConsent(ctx, defaultOPIssuer+"/oidc/auth?"+query.Encode())
	}
	page, err := drive()
	if err != nil {
		t.Logf("attempt 1/2 failed: %v", err)
		page, err = drive()
	}
	if err != nil {
		t.Fatalf("browser walkthrough: %v", err)
	}
	return page
}

func requireShown(t *testing.T, page consentPage, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(page.Text, want) {
			t.Errorf("consent page does not show %q; got:\n%+q", want, page.Text)
		}
	}
	if strings.Contains(page.Text, "\u202E") {
		t.Errorf("consent page shows a raw direction control:\n%+q", page.Text)
	}
}

type consentPage struct {
	Text     string   `json:"text"`
	Headings []string `json:"headings"`
	Injected bool     `json:"injected"`
}

// openSPAConsent signs in at the bundle's password prompt and reads the
// consent page that follows.
func openSPAConsent(ctx context.Context, authorizeURL string) (page consentPage, err error) {
	// innerText, unlike textContent, leaves out what the page does not show.
	const probe = `JSON.stringify({
  text: document.querySelector('#prompt-form').innerText,
  headings: Array.from(document.querySelectorAll('#prompt-form h2'), (h) => h.innerText),
  injected: document.querySelector('#injected') !== null,
})`

	if err := chromedp.Do(ctx,
		chromedp.Navigate(authorizeURL),
		chromedp.WaitVisible(chromedp.CSS(`#prompt-form input[name="password"]`)),
		chromedp.SendKeys(chromedp.CSS(`#prompt-form input[name="username"]`), "demo"),
		chromedp.SendKeys(chromedp.CSS(`#prompt-form input[name="password"]`), "demo"),
	); err != nil {
		return page, fmt.Errorf("password prompt: %w", err)
	}
	if err := spaSubmit(ctx); err != nil {
		return page, err
	}
	if err := chromedp.Do(ctx, chromedp.WaitVisible(chromedp.CSS(`#prompt-form ul.scopes`))); err != nil {
		href, body := spaDump(ctx)
		return page, fmt.Errorf("consent page: %w; at %q with body:\n%s", err, href, body)
	}
	raw, err := chromedp.Run(ctx, chromedp.Evaluate[string](probe))
	if err != nil {
		return page, fmt.Errorf("read the consent page: %w", err)
	}
	if err := json.Unmarshal([]byte(raw), &page); err != nil {
		return page, fmt.Errorf("decode the consent page: %w", err)
	}
	return page, nil
}
