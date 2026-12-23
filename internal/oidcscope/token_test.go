package oidcscope_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/oidcscope"
)

// TestIsToken_EveryByte holds the predicate against the character ranges of
// RFC 6749 §3.3.
func TestIsToken_EveryByte(t *testing.T) {
	t.Parallel()

	for b := range 256 {
		want := b == 0x21 || b >= 0x23 && b <= 0x5b || b >= 0x5d && b <= 0x7e
		name := "a" + string([]byte{byte(b)}) + "z"
		if got := oidcscope.IsToken(name); got != want {
			t.Errorf("IsToken(%q) = %v, want %v", name, got, want)
		}
	}
	for _, name := range []string{"", "日本", "é"} {
		if oidcscope.IsToken(name) {
			t.Errorf("IsToken(%q) = true", name)
		}
	}
	if !oidcscope.AllTokens(nil) || !oidcscope.AllTokens([]string{"openid", "urn:x:read"}) || oidcscope.AllTokens([]string{"openid", "a b"}) {
		t.Error("AllTokens disagrees with IsToken")
	}
}
