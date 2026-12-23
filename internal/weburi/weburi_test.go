package weburi_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/weburi"
)

// The registration package holds every client URI member to this rule and tests
// its reach; these rows are what a caller relies on.
func TestProblem(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]string{
		"https://rp.example/a%5Cb?x=1#f":   "",
		"https://rp.example.:8443/":        "",
		"https://192.0.2.1/":               "",
		"https://[2001:db8::1]/":           "",
		"com.example.app:/cb":              "",
		"com.example.app://0x7f.1/cb":      "", // no browser resolves it
		"/relative":                        "",
		"https://rp.example/%zz":           "", // does not parse
		"https://日本.example/":              "xn-- form",
		"https://ex%E2%80%AEample.com/":    "direction control",
		"https://0x7f.1/":                  "ends in a number",
		"http://127.1/":                    "ends in a number",
		"https://rp;a.example/":            "ASCII letters",
		"https://[2001:DB8:0:0::1]:8443/x": "canonical form, without a zone: [2001:db8::1]",
		"https://[fe80::1%25en0]/":         "canonical form, without a zone: [fe80::1]",
		"https://rp.example/[x]":           "",
		"https://rp.example/cb?q[]=1":      "",
		"https://rp.example/日本":            "RFC 3986",
		"com.example.app:/日本":              "RFC 3986",
	} {
		if got := weburi.Problem(raw); (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Errorf("Problem(%q) = %q, want %q", raw, got, want)
		}
	}
}
