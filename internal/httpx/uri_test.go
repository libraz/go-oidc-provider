package httpx_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/httpx"
)

func TestIsURI(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		"https://rp.example/cb?a=1&b=%2F#f": true,
		"https://[::1]:8443/a;b=(1)!*'$,+~": true,
		"com.example.app:/cb":               true,
		"https://rp.example/%e6":            true,
		"https://rp.example/%":              false,
		"https://rp.example/%2":             false,
		"https://rp.example/%zz":            false,
		"https://rp.example/日":              false,
		"https://rp.example/\xff":           false,
		"https://rp.example/\x7f":           false,
	} {
		if got := httpx.IsURI(value); got != want {
			t.Errorf("IsURI(%q) = %t, want %t", value, got, want)
		}
		if escaped := httpx.EscapeURI(value); want && escaped != value {
			t.Errorf("EscapeURI(%q) = %q, want it unchanged", value, escaped)
		}
	}
	for _, c := range " \"<>\\^`{|}\t\n\x00" {
		if httpx.IsURI("https://rp.example/" + string(c)) {
			t.Errorf("IsURI admits %q", c)
		}
	}
}

func TestEscapeURI(t *testing.T) {
	t.Parallel()
	if got := httpx.EscapeURI("https://[::1]/[x]?a[]=?[1]#[f]"); got != "https://[::1]/[x]?a%5B%5D=?%5B1%5D#[f]" {
		t.Errorf("brackets: got %s", got)
	}
	const in = "https://rp.example/a\\b \"<>^`{|}日\xff%2f?q=%zz"
	const want = "https://rp.example/a%5Cb%20%22%3C%3E%5E%60%7B%7C%7D%E6%97%A5%FF%2f?q=%zz"
	if got := httpx.EscapeURI(in); got != want {
		t.Errorf("got %s want %s", got, want)
	}
}
