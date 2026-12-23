package op_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// routePathOptions sets one path through each option that takes one.
var routePathOptions = map[string]func(path string) op.Option{
	"WithMountPrefix":     op.WithMountPrefix,
	"WithEndpoints.Token": func(p string) op.Option { return op.WithEndpoints(op.Endpoints{Token: p}) },
	"WithUI: SPAUI.LoginMount": func(p string) op.Option {
		return op.WithUI(op.SPAUI{LoginMount: p})
	},
}

// The OP publishes a configured path as written, so a path that is no valid
// URL path without escaping is refused when the provider is built.
func TestNew_RefusesPathCharactersAURLHasToEscape(t *testing.T) {
	t.Parallel()
	for option, build := range routePathOptions {
		for _, path := range []string{`/a"b`, "/日本", "/é", "/a<b", "/a>b", "/a[b", "/a]b", "/a^b", "/a`b", "/a|b", "/a\xff"} {
			t.Run(option+" "+path, func(t *testing.T) {
				t.Parallel()
				_, err := op.New(append(validBaseOptsWithInmem(t), build(path))...)
				if err == nil {
					t.Fatalf("op.New accepted %q", path)
				}
				if !strings.Contains(err.Error(), option) {
					t.Errorf("error = %q, want it to name %s", err, option)
				}
			})
		}
	}
}

func TestNew_AcceptsEveryUnescapedPathCharacter(t *testing.T) {
	t.Parallel()
	const path = "/azAZ09-._~!$&'()*+,;=:@/b"
	if u, err := url.Parse(path); err != nil || u.EscapedPath() != path {
		t.Fatalf("%q is not a path without escapes: %v", path, err)
	}
	for option, build := range routePathOptions {
		t.Run(option, func(t *testing.T) {
			t.Parallel()
			if _, err := op.New(append(validBaseOptsWithInmem(t), build(path))...); err != nil {
				t.Errorf("op.New: %v", err)
			}
		})
	}
}

// An issuer may escape its path, and its published URLs are then valid.
func TestNew_AcceptsAnIssuerWithAnEscapedPath(t *testing.T) {
	t.Parallel()
	for _, issuer := range []string{"https://idp.example.com/%E6%97%A5", "https://idp.example.com/a%22b"} {
		if _, err := op.New(append(validBaseOptsWithInmem(t), op.WithIssuer(issuer))...); err != nil {
			t.Errorf("op.New with issuer %q: %v", issuer, err)
		}
	}
}
