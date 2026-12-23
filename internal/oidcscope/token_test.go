package oidcscope_test

import (
	"slices"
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
}

func TestGrantable_LeavesOutWhatReadsAsSeveral(t *testing.T) {
	t.Parallel()

	held := []string{"read", "a b", "", " ", "日本", "x "}
	if got := oidcscope.Grantable(held); !slices.Equal(got, []string{"read", "日本"}) {
		t.Errorf("Grantable(%q) = %q", held, got)
	}
	if held[1] != "a b" {
		t.Errorf("the input was modified: %q", held)
	}
}
