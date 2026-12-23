package authorizeendpoint

import (
	"net/url"
	"testing"
)

// TestMergeRedirectParams_KeepsRegisteredBytes pins that a response adds
// its parameters to the registered URL without rewriting its path or query.
func TestMergeRedirectParams_KeepsRegisteredBytes(t *testing.T) {
	t.Parallel()

	got, err := mergeRedirectParams(`https://rp.example.com/a"b/日本?z=1&a;b=2`, url.Values{"code": {"c"}, "state": {""}})
	if err != nil {
		t.Fatalf("mergeRedirectParams: %v", err)
	}
	if want := `https://rp.example.com/a"b/日本?z=1&a;b=2&code=c`; got != want {
		t.Errorf("got %s want %s", got, want)
	}
}
