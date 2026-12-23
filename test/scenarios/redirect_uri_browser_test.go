package scenarios_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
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
		if row.browserHost != "" && row.browserHost != browserRefuses && !namesHost(row.uri, row.browserHost) {
			t.Errorf("%+q: a browser goes to %q", row.uri, row.browserHost)
		}
	}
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
	p := scenariokit.AuthorizeParams{ClientID: clientID, RedirectURI: uri, Scope: "openid", PKCE: scenariokit.NewPKCEPair("")}
	query := p.Values()
	query.Set("prompt", "none")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tk.Server.URL+"/oidc/auth?"+query.Encode(), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tk.HTTPClient(nil).Transport.RoundTrip(req) // a client would parse Location
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	location := resp.Header.Get("Location")
	at := strings.Index(location, "error=")
	if at < 1 {
		if location != "" {
			t.Errorf("%+q: Location %+q carries no error", uri, location)
		}
		return ""
	}
	return location[:at-1]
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
