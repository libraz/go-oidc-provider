package authorize_test

import (
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
)

func TestACRValueUnsupportedDescription(t *testing.T) {
	t.Parallel()

	for value, named := range map[string]string{
		"urn:example:loa3":       "urn:example:loa3",
		`a"b`:                    "a?b",
		`a\b`:                    "a?b",
		"a\nb":                   "a?b",
		"a\x7fb":                 "a?b",
		"\u00e9":                 "?",
		strings.Repeat("a", 100): strings.Repeat("a", 61) + "...",
	} {
		want := "acr_values entry " + named + " is not advertised in acr_values_supported"
		if got := authorize.ACRValueUnsupportedDescription(value); got != want {
			t.Errorf("ACRValueUnsupportedDescription(%q) = %q, want %q", value, got, want)
		}
	}
}
