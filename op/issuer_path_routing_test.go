package op_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// The router matches decoded paths, so an issuer path it would split or read
// otherwise is refused, and the error says what is wrong with it.
func TestNew_RefusesAnIssuerPathItCannotRoute(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]string{
		"/a%2Fb":    "escaped slash (%2F)",
		"/a%2fb":    "escaped slash (%2F)",
		"/a/%2F/b":  "escaped slash (%2F)",
		"/%2Fa":     "escaped slash (%2F)",
		"/a%20b":    "' '",
		"/a b":      "' '",
		"/a%25b":    "'%'",
		"/a%2541":   "'%'",
		"/a%3Fb":    "'?'",
		"/a%23b":    "'#'",
		"/a%7Bb%7D": "'{'",
		"/a%5Cb":    `'\\'`,
		"/a%00b":    `'\x00'`,
		"/a%0Ab":    `'\n'`,
		"/a%7Fb":    `'\x7f'`,
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			_, err := op.New(append(validBaseOptsWithInmem(t), op.WithIssuer("https://idp.example.com"+path))...)
			if err == nil {
				t.Fatal("op.New accepted the issuer")
			}
			if !strings.Contains(err.Error(), "WithIssuer: issuer ") || !strings.Contains(err.Error(), want) {
				t.Errorf("error = %q, want WithIssuer and %s", err, want)
			}
		})
	}
}

// Every endpoint answers at the URL published under an escaped issuer path.
func TestNew_ServesAnIssuerWithAnEscapedPath(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/a%2Eb", "/a%22b", "/a%3Bb", "/%7Ea", "/%61b", "/%E6%97%A5", "/%e6%97%a5", "/a%5B%5D"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			tk := testkit.NewProvider(t, testkit.WithIssuer("https://idp.example.com"+path), testkit.WithOptions(op.WithSharedSignals()))
			const wellKnown = "/.well-known/openid-configuration"
			for _, target := range []string{"/.well-known/ssf-configuration" + path, wellKnown + path, path + wellKnown, path + "/oidc/jwks", path + "/oidc/auth", path + "/oidc/token"} {
				resp := httpGet(t, tk.Server.URL+target)
				resp.Body.Close()
				if resp.StatusCode == http.StatusNotFound {
					t.Errorf("GET %s = 404", target)
				}
			}
		})
	}
}
