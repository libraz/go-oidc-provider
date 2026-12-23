package scenarios_test

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// browserRefuses stands for a URL a browser does not open.
const browserRefuses = "refused"

// redirectSpelling is one way to write a redirect URI.
type redirectSpelling struct {
	uri string
	// registers is whether dynamic registration accepts it.
	registers bool
	// location is what the OP redirects a client that already stores it to,
	// empty when it does not redirect.
	location string
	// browserHost is the host a browser reads in location.
	browserHost string
}

// TestRedirectURISpelling_BrowserGoesToTheRegisteredHost registers
// each spelling, and sends a client that already stores it an authorization
// error. A browser that follows the redirect reaches the host the client record
// names, or nothing.
func TestRedirectURISpelling_BrowserGoesToTheRegisteredHost(t *testing.T) {
	t.Parallel()

	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithDynamicRegistration(op.DynamicRegistration{})))
	iat, err := tk.OP.IssueInitialAccessToken(context.Background(), op.InitialAccessTokenSpec{MaxUses: 2 * len(redirectSpellings)})
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range redirectSpellings {
		if got := registersRedirect(t, tk, iat.Value, row.uri, false); got != row.registers {
			t.Errorf("%+q as redirect_uri: registered = %t, want %t", row.uri, got, row.registers)
		}
		if got := registersRedirect(t, tk, iat.Value, row.uri, true); got != row.registers {
			t.Errorf("%+q as post_logout_redirect_uri: registered = %t, want %t", row.uri, got, row.registers)
		}

		id := "stored-" + strconv.Itoa(i)
		tk.RegisterClient(t, testkit.ClientFixture{
			ID: id, RedirectURIs: []string{row.uri}, Scopes: []string{"openid"},
			TokenEndpointAuthMethod: "none", PublicClient: true,
		})
		if got := errorRedirectBase(t, tk, id, row.uri); got != row.location {
			t.Errorf("%+q as stored: redirected to %+q, want %+q", row.uri, got, row.location)
		}
		wantAction, _, _ := strings.Cut(row.location, "?") // the query is escaped as it is, not rebuilt
		if got := formPostAction(t, tk, id, row.uri); got != wantAction {
			t.Errorf("%+q as stored: form_post action %+q, want %+q", row.uri, got, wantAction)
		}
		if row.browserHost != "" && row.browserHost != browserRefuses && !namesHost(row.uri, row.browserHost) {
			t.Errorf("%+q: a browser goes to %q", row.uri, row.browserHost)
		}
	}
}

// TestRedirectURISpelling_LogoutGoesToTheRegisteredHost signs out of a client
// that already stores each spelling as a post_logout_redirect_uri. The browser
// gets the target a login redirect would have, or the signed-out page without a
// Location, and the session ends either way. A value that is malformed text is
// refused before that, and the session stays.
func TestRedirectURISpelling_LogoutGoesToTheRegisteredHost(t *testing.T) {
	t.Parallel()

	const callback = "https://rp.example/cb"
	events := scenariokit.NewAuditCapture()
	tk := testkit.NewProvider(t, testkit.WithOptions(op.WithAuditLogger(events.Logger())))
	stored := make([]string, len(redirectSpellings))
	for i, row := range redirectSpellings {
		stored[i] = row.uri
	}
	tk.RegisterClient(t, testkit.ClientFixture{
		ID: "rp-logout", RedirectURIs: []string{callback}, PostLogoutRedirectURIs: stored,
		Scopes: []string{"openid"}, TokenEndpointAuthMethod: "none", PublicClient: true,
	})
	for i, row := range redirectSpellings {
		subject := "user-" + strconv.Itoa(i)
		status, location, page := signOut(t, tk, subject, scenariokit.AuthorizeParams{
			ClientID: "rp-logout", RedirectURI: callback, Scope: "openid", PKCE: scenariokit.NewPKCEPair(""),
		}, row.uri)
		wantStatus, wantLocation, wantEnded := http.StatusFound, row.location+"?state=x", 1
		if strings.Contains(row.location, "?") {
			wantLocation = row.location + "&state=x"
		}
		switch {
		case !utf8.ValidString(row.uri) || strings.ContainsFunc(row.uri, unicode.IsControl):
			wantStatus, wantLocation, wantEnded = http.StatusBadRequest, "", 0
		case row.location == "":
			wantStatus, wantLocation = http.StatusOK, ""
		}
		if status != wantStatus || location != wantLocation {
			t.Errorf("%+q: status = %d, Location %+q, want %d and %+q", row.uri, status, location, wantStatus, wantLocation)
		}
		if wantLocation == "" && (strings.Contains(page, row.uri) || strings.Contains(page, "other.example")) {
			t.Errorf("%+q: the page names the target: %s", row.uri, page)
		}
		ended := 0
		for _, ev := range events.EventsByName("session.destroyed") {
			if slices.ContainsFunc(ev.Attrs, func(a slog.Attr) bool { return a.Key == "actor_id" && a.Value.String() == subject }) {
				ended++
			}
		}
		if ended != wantEnded {
			t.Errorf("%+q: %d session.destroyed events, want %d", row.uri, ended, wantEnded)
		}
		refused := 0
		for _, ev := range events.EventsByName(string(audit.RedirectURIMismatch)) {
			if auditValue(ev, "redirect_uri") == row.uri && auditValue(ev, "registered") == "true" &&
				auditValue(ev, "endpoint") == "end_session" && auditValue(ev, "client_id") == "rp-logout" {
				refused++
			}
		}
		wantRefused := 0
		if wantStatus == http.StatusOK {
			wantRefused = 1
		}
		if refused != wantRefused {
			t.Errorf("%+q: %d events name the refused target, want %d", row.uri, refused, wantRefused)
		}
	}
}

// signOut signs subject in, then out with target as post_logout_redirect_uri.
func signOut(t *testing.T, tk *testkit.Provider, subject string, params scenariokit.AuthorizeParams, target string) (status int, location, page string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := tk.HTTPClient(jar)
	flow := scenariokit.RunCodeFlowWithClient(t, tk, client, subject, params)
	tokens := scenariokit.ExchangeCode(t, tk, scenariokit.ExchangeCodeRequest{
		RedirectURI: params.RedirectURI, Code: flow.Code, Verifier: params.PKCE.Verifier,
		Extra: url.Values{"client_id": {params.ClientID}},
	})
	if tokens.IDToken == "" {
		t.Fatalf("no ID Token: status = %d, %v", tokens.StatusCode, tokens.Raw)
	}
	query := url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {target}, "state": {"x"}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tk.Server.URL+"/oidc/end_session?"+query.Encode(), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range jar.Cookies(req.URL) {
		req.AddCookie(c)
	}
	resp, err := client.Transport.RoundTrip(req) // a client would parse Location
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header.Get("Location"), string(body)
}

func registersRedirect(t *testing.T, tk *testkit.Provider, iat, uri string, postLogout bool) bool {
	t.Helper()
	app, other := "web", "https://rp.example/other"
	if strings.HasPrefix(uri, "com.") {
		app, other = "native", "com.example.app:/other"
	}
	doc := map[string]any{"application_type": app, "token_endpoint_auth_method": "none", "redirect_uris": []string{uri}}
	if postLogout {
		doc["redirect_uris"], doc["post_logout_redirect_uris"] = []string{other}, []string{uri}
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	// Marshal replaces a byte that is not UTF-8; send it as it is.
	body = bytes.ReplaceAll(body, []byte(`\ufffd`), []byte("\xff"))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tk.Server.URL+"/oidc/register", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+iat)
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusBadRequest {
		answer, _ := io.ReadAll(resp.Body)
		t.Errorf("%+q: status = %d: %s", uri, resp.StatusCode, answer)
	}
	return resp.StatusCode == http.StatusCreated
}

// errorRedirectBase returns the Location of a prompt=none error up to the
// parameters the OP added.
func errorRedirectBase(t *testing.T, tk *testkit.Provider, clientID, uri string) string {
	t.Helper()
	location, _ := promptNoneError(t, tk, clientID, uri, "query")
	at := strings.Index(location, "error=")
	if at < 1 {
		if location != "" {
			t.Errorf("%+q: Location %+q carries no error", uri, location)
		}
		return ""
	}
	return location[:at-1]
}

// formPostAction returns the action of the form a prompt=none error is posted
// with, up to its query.
func formPostAction(t *testing.T, tk *testkit.Provider, clientID, uri string) string {
	t.Helper()
	location, page := promptNoneError(t, tk, clientID, uri, "form_post")
	if location != "" {
		t.Errorf("%+q: form_post answered with Location %+q", uri, location)
	}
	_, rest, found := strings.Cut(page, `<form method="post" action="`)
	if !found {
		return ""
	}
	action, _, _ := strings.Cut(rest, `"`)
	action, _, _ = strings.Cut(html.UnescapeString(action), "?")
	return action
}

// promptNoneError sends a prompt=none request without a session.
func promptNoneError(t *testing.T, tk *testkit.Provider, clientID, uri, mode string) (location, page string) {
	t.Helper()
	p := scenariokit.AuthorizeParams{ClientID: clientID, RedirectURI: uri, Scope: "openid", PKCE: scenariokit.NewPKCEPair("")}
	query := p.Values()
	query.Set("prompt", "none")
	query.Set("response_mode", mode)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tk.Server.URL+"/oidc/auth?"+query.Encode(), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tk.HTTPClient(nil).Transport.RoundTrip(req) // a client would parse Location
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.Header.Get("Location"), string(body)
}

// namesHost reports whether browserHost is the host of uri: the same name, the
// xn-- form of a name outside ASCII, or the same address.
func namesHost(uri, browserHost string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if strings.ContainsFunc(host, func(r rune) bool { return r > '~' }) {
		return strings.Contains(browserHost, "xn--")
	}
	browserHost = strings.Trim(browserHost, "[]")
	registered, err := netip.ParseAddr(host)
	if err != nil {
		return host == browserHost
	}
	reached, err := netip.ParseAddr(browserHost)
	return err == nil && registered == reached
}

// The browserHost column holds what "new URL(location).hostname" of Node 24, a
// WHATWG URL parser as browsers have, gives for the location column.
var redirectSpellings = []redirectSpelling{
	{"https://rp.example/a b", false, "https://rp.example/a%20b", "rp.example"},
	{"https://rp.example/ other.example/cb", false, "https://rp.example/%20other.example/cb", "rp.example"},
	{"https://rp.example/cb?q= ", false, "https://rp.example/cb?q=%20", "rp.example"},
	{"https://rp .example/cb", false, "", ""},
	{"https://rp.example other.example/cb", false, "", ""},
	{"https://rp.example/cb ", false, "https://rp.example/cb%20", "rp.example"},
	{"https://rp.example/a\"b", false, "https://rp.example/a%22b", "rp.example"},
	{"https://rp.example/\"other.example/cb", false, "https://rp.example/%22other.example/cb", "rp.example"},
	{"https://rp.example/cb?q=\"", false, "https://rp.example/cb?q=%22", "rp.example"},
	{"https://rp\".example/cb", false, "https://rp%22.example/cb", "rp\".example"},
	{"https://rp.example\"other.example/cb", false, "https://rp.example%22other.example/cb", "rp.example\"other.example"},
	{"https://rp.example/cb\"", false, "https://rp.example/cb%22", "rp.example"},
	{"https://rp.example/a<b", false, "https://rp.example/a%3Cb", "rp.example"},
	{"https://rp.example/<other.example/cb", false, "https://rp.example/%3Cother.example/cb", "rp.example"},
	{"https://rp.example/cb?q=<", false, "https://rp.example/cb?q=%3C", "rp.example"},
	{"https://rp<.example/cb", false, "https://rp%3C.example/cb", "refused"},
	{"https://rp.example<other.example/cb", false, "https://rp.example%3Cother.example/cb", "refused"},
	{"https://rp.example/cb<", false, "https://rp.example/cb%3C", "rp.example"},
	{"https://rp.example/a>b", false, "https://rp.example/a%3Eb", "rp.example"},
	{"https://rp.example/>other.example/cb", false, "https://rp.example/%3Eother.example/cb", "rp.example"},
	{"https://rp.example/cb?q=>", false, "https://rp.example/cb?q=%3E", "rp.example"},
	{"https://rp>.example/cb", false, "https://rp%3E.example/cb", "refused"},
	{"https://rp.example>other.example/cb", false, "https://rp.example%3Eother.example/cb", "refused"},
	{"https://rp.example/cb>", false, "https://rp.example/cb%3E", "rp.example"},
	{"https://rp.example/a\\b", false, "https://rp.example/a%5Cb", "rp.example"},
	{"https://rp.example/\\other.example/cb", false, "https://rp.example/%5Cother.example/cb", "rp.example"},
	{"https://rp.example/cb?q=\\", false, "https://rp.example/cb?q=%5C", "rp.example"},
	{"https://rp\\.example/cb", false, "", ""},
	{"https://rp.example\\other.example/cb", false, "", ""},
	{"https://rp.example/cb\\", false, "https://rp.example/cb%5C", "rp.example"},
	{"https://rp.example/a^b", false, "https://rp.example/a%5Eb", "rp.example"},
	{"https://rp.example/^other.example/cb", false, "https://rp.example/%5Eother.example/cb", "rp.example"},
	{"https://rp.example/cb?q=^", false, "https://rp.example/cb?q=%5E", "rp.example"},
	{"https://rp^.example/cb", false, "", ""},
	{"https://rp.example^other.example/cb", false, "", ""},
	{"https://rp.example/cb^", false, "https://rp.example/cb%5E", "rp.example"},
	{"https://rp.example/a`b", false, "https://rp.example/a%60b", "rp.example"},
	{"https://rp.example/`other.example/cb", false, "https://rp.example/%60other.example/cb", "rp.example"},
	{"https://rp.example/cb?q=`", false, "https://rp.example/cb?q=%60", "rp.example"},
	{"https://rp`.example/cb", false, "", ""},
	{"https://rp.example`other.example/cb", false, "", ""},
	{"https://rp.example/cb`", false, "https://rp.example/cb%60", "rp.example"},
	{"https://rp.example/a{b", false, "https://rp.example/a%7Bb", "rp.example"},
	{"https://rp.example/{other.example/cb", false, "https://rp.example/%7Bother.example/cb", "rp.example"},
	{"https://rp.example/cb?q={", false, "https://rp.example/cb?q=%7B", "rp.example"},
	{"https://rp{.example/cb", false, "", ""},
	{"https://rp.example{other.example/cb", false, "", ""},
	{"https://rp.example/cb{", false, "https://rp.example/cb%7B", "rp.example"},
	{"https://rp.example/a|b", false, "https://rp.example/a%7Cb", "rp.example"},
	{"https://rp.example/|other.example/cb", false, "https://rp.example/%7Cother.example/cb", "rp.example"},
	{"https://rp.example/cb?q=|", false, "https://rp.example/cb?q=%7C", "rp.example"},
	{"https://rp|.example/cb", false, "", ""},
	{"https://rp.example|other.example/cb", false, "", ""},
	{"https://rp.example/cb|", false, "https://rp.example/cb%7C", "rp.example"},
	{"https://rp.example/a}b", false, "https://rp.example/a%7Db", "rp.example"},
	{"https://rp.example/}other.example/cb", false, "https://rp.example/%7Dother.example/cb", "rp.example"},
	{"https://rp.example/cb?q=}", false, "https://rp.example/cb?q=%7D", "rp.example"},
	{"https://rp}.example/cb", false, "", ""},
	{"https://rp.example}other.example/cb", false, "", ""},
	{"https://rp.example/cb}", false, "https://rp.example/cb%7D", "rp.example"},
	{"https://rp.example/a\x09b", false, "", ""},
	{"https://rp.example/\x09other.example/cb", false, "", ""},
	{"https://rp.example/cb?q=\x09", false, "", ""},
	{"https://rp\x09.example/cb", false, "", ""},
	{"https://rp.example\x09other.example/cb", false, "", ""},
	{"https://rp.example/cb\x09", false, "", ""},
	{"https://rp.example/a\x0db", false, "", ""},
	{"https://rp.example/\x0dother.example/cb", false, "", ""},
	{"https://rp.example/cb?q=\x0d", false, "", ""},
	{"https://rp\x0d.example/cb", false, "", ""},
	{"https://rp.example\x0dother.example/cb", false, "", ""},
	{"https://rp.example/cb\x0d", false, "", ""},
	{"https://rp.example/a\x0ab", false, "", ""},
	{"https://rp.example/\x0aother.example/cb", false, "", ""},
	{"https://rp.example/cb?q=\x0a", false, "", ""},
	{"https://rp\x0a.example/cb", false, "", ""},
	{"https://rp.example\x0aother.example/cb", false, "", ""},
	{"https://rp.example/cb\x0a", false, "", ""},
	{"https://rp.example/a\x00b", false, "", ""},
	{"https://rp.example/\x00other.example/cb", false, "", ""},
	{"https://rp.example/cb?q=\x00", false, "", ""},
	{"https://rp\x00.example/cb", false, "", ""},
	{"https://rp.example\x00other.example/cb", false, "", ""},
	{"https://rp.example/cb\x00", false, "", ""},
	{"https://rp.example/a日b", false, "https://rp.example/a%E6%97%A5b", "rp.example"},
	{"https://rp.example/日other.example/cb", false, "https://rp.example/%E6%97%A5other.example/cb", "rp.example"},
	{"https://rp.example/cb?q=日", false, "https://rp.example/cb?q=%E6%97%A5", "rp.example"},
	{"https://rp日.example/cb", false, "https://rp%E6%97%A5.example/cb", "xn--rp-7t7d.example"},
	{"https://rp.example日other.example/cb", false, "https://rp.example%E6%97%A5other.example/cb", "rp.xn--exampleother-nq9y.example"},
	{"https://rp.example/cb日", false, "https://rp.example/cb%E6%97%A5", "rp.example"},
	{"https://rp.example/a%b", false, "", ""},
	{"https://rp.example/%other.example/cb", false, "", ""},
	{"https://rp.example/cb?q=%", false, "https://rp.example/cb?q=%", "rp.example"},
	{"https://rp%.example/cb", false, "", ""},
	{"https://rp.example%other.example/cb", false, "", ""},
	{"https://rp.example/cb%", false, "", ""},
	{"https://rp.example/a%zzb", false, "", ""},
	{"https://rp.example/%zzother.example/cb", false, "", ""},
	{"https://rp.example/cb?q=%zz", false, "https://rp.example/cb?q=%zz", "rp.example"},
	{"https://rp%zz.example/cb", false, "", ""},
	{"https://rp.example%zzother.example/cb", false, "", ""},
	{"https://rp.example/cb%zz", false, "", ""},
	{"https://rp.example/a\xffb", false, "https://rp.example/a%FFb", "rp.example"},
	{"https://rp.example/\xffother.example/cb", false, "https://rp.example/%FFother.example/cb", "rp.example"},
	{"https://rp.example/cb?q=\xff", false, "https://rp.example/cb?q=%FF", "rp.example"},
	{"https://rp\xff.example/cb", false, "https://rp%FF.example/cb", "refused"},
	{"https://rp.example\xffother.example/cb", false, "https://rp.example%FFother.example/cb", "refused"},
	{"https://rp.example/cb\xff", false, "https://rp.example/cb%FF", "rp.example"},
	{"https://rp.example/a%5Cb", true, "https://rp.example/a%5Cb", "rp.example"},
	{"https://rp.example/%5Cother.example/cb", true, "https://rp.example/%5Cother.example/cb", "rp.example"},
	{"https://rp.example/cb?q=%5C", true, "https://rp.example/cb?q=%5C", "rp.example"},
	{"https://rp%5C.example/cb", false, "", ""},
	{"https://rp.example%5Cother.example/cb", false, "", ""},
	{"https://rp.example/cb%5C", true, "https://rp.example/cb%5C", "rp.example"},
	{"https://rp.example/a%2Fb", true, "https://rp.example/a%2Fb", "rp.example"},
	{"https://rp.example/%2Fother.example/cb", true, "https://rp.example/%2Fother.example/cb", "rp.example"},
	{"https://rp.example/cb?q=%2F", true, "https://rp.example/cb?q=%2F", "rp.example"},
	{"https://rp%2F.example/cb", false, "", ""},
	{"https://rp.example%2Fother.example/cb", false, "", ""},
	{"https://rp.example/cb%2F", true, "https://rp.example/cb%2F", "rp.example"},
	{"https://rp.example/[x]", true, "https://rp.example/[x]", "rp.example"},
	{"https://rp.example/cb?q=[x]", true, "https://rp.example/cb?q=%5Bx%5D", "rp.example"},
	{"https://rp.example\\@other.example/cb", false, "", ""},
	{"https://rp.example/\\other", false, "https://rp.example/%5Cother", "rp.example"},
	{"https:\\\\other.example/cb", false, "", ""},
	{"https:/\\other.example/cb", false, "", ""},
	{"https:///other.example/cb", false, "", ""},
	{"https:other.example/cb", false, "", ""},
	{"https:/other.example/cb", false, "", ""},
	{"https://rp.example@other.example/cb", false, "https://rp.example@other.example/cb", "other.example"},
	{"https://rp.example:@other.example/cb", false, "https://rp.example:@other.example/cb", "other.example"},
	{"https://rp.example%40other.example/cb", false, "", ""},
	{" https://rp.example/cb", false, "", ""},
	{"ht\x09tps://rp.example/cb", false, "", ""},
	{"https://ＲＰ.example/cb", false, "", ""},
	{"https://rp。example/cb", false, "", ""},
	{"https://rp\xc2\xad.example/cb", false, "", ""},
	{"https://日本.example/cb", false, "https://%E6%97%A5%E6%9C%AC.example/cb", "xn--wgv71a.example"},
	{"https://rp／other.example/cb", false, "https://rp%EF%BC%8Fother.example/cb", "refused"},
	{"https://0x7f.1/cb", false, "", ""},
	{"https://2130706433/cb", false, "", ""},
	{"https://RP.example/cb", true, "https://RP.example/cb", "rp.example"},
	{"https://rp.example:443/cb", true, "https://rp.example:443/cb", "rp.example"},
	{"https://rp.example./cb", true, "https://rp.example./cb", "rp.example."},
	{"https://rp.example/../cb", true, "https://rp.example/../cb", "rp.example"},
	{"com.example.app:\\\\other.example/cb", false, "com.example.app:%5C%5Cother.example/cb", ""},
	{"com.example.app:/cb", true, "com.example.app:/cb", ""},
	{"http://127.0.0.1\\@other.example/cb", false, "", ""},
	{"http://127.1/cb", false, "", ""},
	{"https://[::1]/cb", true, "https://[::1]/cb", "[::1]"},
	{"https://[::ffff:1.2.3.4]/cb", true, "https://[::ffff:1.2.3.4]/cb", "[::ffff:102:304]"},
}
