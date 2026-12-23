package op_test

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const unescapedIssuerWarning = "the issuer path has characters that a URL has to percent-encode"

// An issuer path that is no valid URL path is accepted and named once at
// startup, with the spelling that would be valid.
func TestNew_WarnsAboutAnUnescapedIssuerPath(t *testing.T) {
	t.Parallel()
	const host = "https://idp.example.com"
	for path, valid := range map[string]string{
		"/日本":                  "/%E6%97%A5%E6%9C%AC",
		`/a"b`:                 "/a%22b",
		"/a<b>|^`":             "/a%3Cb%3E%7C%5E%60",
		"/a[b]":                "/a%5Bb%5D",
		"/%E6%97%A5本":          "/%E6%97%A5%E6%9C%AC",
		"":                     "",
		"/tenant":              "",
		"/-._~!$&'()*+,;=:@/b": "",
		"/%E6%97%A5%E6%9C%AC":  "",
		"/a%22b%3c":            "",
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			logged, err := newWithInfoLog(t, append(validBaseOpts(t), op.WithIssuer(host+path))...)
			if err != nil {
				t.Fatalf("op.New: %v", err)
			}
			var warnings []string
			for line := range strings.Lines(logged) {
				if strings.Contains(line, unescapedIssuerWarning) {
					warnings = append(warnings, line)
				}
			}
			if valid == "" {
				if len(warnings) != 0 {
					t.Errorf("unexpected warning: %s", warnings)
				}
				return
			}
			if len(warnings) != 1 {
				t.Fatalf("issuer warnings = %d, want 1; log:\n%s", len(warnings), logged)
			}
			if want := "valid_spelling=" + host + valid + "\n"; !strings.Contains(warnings[0], "WARN") || !strings.HasSuffix(warnings[0], want) {
				t.Errorf("warning = %s, want a WARN that ends with %s", warnings[0], want)
			}
			if u, err := url.Parse(host + valid); err != nil || u.EscapedPath() != valid {
				t.Errorf("%s is no valid spelling: %v", valid, err)
			}
		})
	}
}

// Clients compare the issuer byte by byte, so what the OP publishes under an
// unescaped one stays as configured.
func TestDiscovery_PublishesAnUnescapedIssuerUnchanged(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.example.com/日本"
	tk := testkit.NewProvider(t, testkit.WithIssuer(issuer))
	body, ok := fetchDiscovery(t, tk.Server.URL+"/.well-known/openid-configuration/日本")
	if !ok {
		return
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	for member, want := range map[string]string{
		"issuer":                 issuer,
		"authorization_endpoint": issuer + "/oidc/auth",
		"token_endpoint":         issuer + "/oidc/token",
		"jwks_uri":               issuer + "/oidc/jwks",
	} {
		if got := doc[member]; got != want {
			t.Errorf("%s = %v, want %s", member, got, want)
		}
	}
}
