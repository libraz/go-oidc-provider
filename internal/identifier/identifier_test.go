package identifier_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/identifier"
)

func TestHasOuterSpace(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		in   string
		want bool
	}{
		"empty":             {"", false},
		"plain":             {"alice", false},
		"inner space":       {"alice smith", false},
		"trailing space":    {"alice ", true},
		"leading space":     {" alice", true},
		"only space":        {" ", true},
		"trailing newline":  {"alice\n", true},
		"no-break space":    {"alice\u00A0", true},
		"ideographic space": {"\u3000alice", true},
		"zero-width space":  {"alice\u200B", false},
		"invalid UTF-8":     {"alice\xA0", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := identifier.HasOuterSpace(tc.in); got != tc.want {
				t.Errorf("HasOuterSpace(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}
