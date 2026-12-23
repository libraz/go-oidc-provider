package authorizeendpoint

import (
	"net/url"
	"testing"
)

// TestMergeRedirectParams_KeepsRegisteredBytes pins that a response adds
// its parameters to the registered URL without rewriting it. Only what a URI
// cannot carry is escaped, because a browser would read "\" as "/".
func TestMergeRedirectParams_KeepsRegisteredBytes(t *testing.T) {
	t.Parallel()

	for registered, want := range map[string]string{
		"https://rp.example.com/%e6%2f?z=%20&a;b=2": "https://rp.example.com/%e6%2f?z=%20&a;b=2&code=c",
		`https://rp.example.com/a"b/日本?z=1`:         "https://rp.example.com/a%22b/%E6%97%A5%E6%9C%AC?z=1&code=c",
		`https://rp.example.com/a\b`:                "https://rp.example.com/a%5Cb?code=c",
	} {
		got, err := mergeRedirectParams(registered, url.Values{"code": {"c"}, "state": {""}})
		if err != nil {
			t.Fatalf("mergeRedirectParams: %v", err)
		}
		if got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
}
