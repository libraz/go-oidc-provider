package authorizeendpoint

import (
	"net/url"
	"testing"
)

// TestMergeRedirectParams_KeepsRegisteredQueryBytes pins that a response adds
// its parameters to the registered query without rewriting or dropping any.
func TestMergeRedirectParams_KeepsRegisteredQueryBytes(t *testing.T) {
	t.Parallel()

	got, err := mergeRedirectParams("https://rp.example.com/cb?z=1&a;b=2", url.Values{"code": {"c"}, "state": {""}})
	if err != nil {
		t.Fatalf("mergeRedirectParams: %v", err)
	}
	if want := "https://rp.example.com/cb?z=1&a;b=2&code=c"; got != want {
		t.Errorf("got %s want %s", got, want)
	}
}
