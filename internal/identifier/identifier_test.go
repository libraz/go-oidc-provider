package identifier_test

import (
	"strings"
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

func TestStorableAndAcceptable(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		in         string
		storable   bool
		acceptable bool
	}{
		"empty":                    {"", true, true},
		"plain":                    {"alice", true, true},
		"outer space":              {"alice ", true, false},
		"longest":                  {strings.Repeat("a", identifier.MaxLen), true, true},
		"one too long":             {strings.Repeat("a", identifier.MaxLen+1), false, false},
		"longest, four-byte runes": {strings.Repeat("\U0001F511", identifier.MaxLen), true, true},
		"one four-byte rune more":  {strings.Repeat("\U0001F511", identifier.MaxLen+1), false, false},
		"NUL":                      {"ali\x00ce", false, false},
		"invalid UTF-8":            {"ali\xffce", false, false},
		"encoded surrogate":        {"\xed\xa0\x80", false, false},
		"replacement character":    {"\uFFFD", true, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := identifier.Storable(tc.in); got != tc.storable {
				t.Errorf("Storable(%q) = %v, want %v", tc.in, got, tc.storable)
			}
			if got := identifier.Acceptable(tc.in); got != tc.acceptable {
				t.Errorf("Acceptable(%q) = %v, want %v", tc.in, got, tc.acceptable)
			}
		})
	}
}

func TestStorableAuthContext(t *testing.T) {
	t.Parallel()
	longest, tooLong := strings.Repeat("a", identifier.MaxLen), strings.Repeat("a", identifier.MaxLen+1)
	for name, tc := range map[string]struct {
		acr  string
		amr  []string
		want bool
	}{
		"empty":                 {"", nil, true},
		"longest":               {longest, []string{longest}, true},
		"acr too long":          {tooLong, nil, false},
		"second amr too long":   {"urn:x", []string{"pwd", tooLong}, false},
		"amr with a NUL":        {"urn:x", []string{"o\x00tp"}, false},
		"amr that is not UTF-8": {"urn:x", []string{"\xff"}, false},
	} {
		if got := identifier.StorableAuthContext(tc.acr, tc.amr); got != tc.want {
			t.Errorf("%s: StorableAuthContext = %v, want %v", name, got, tc.want)
		}
	}
}
