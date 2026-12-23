package authorize_test

import (
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authorize"
)

func TestACRValueUnsupportedDescription(t *testing.T) {
	t.Parallel()

	const unnamed = "an acr_values entry is not advertised in acr_values_supported"
	for value, want := range map[string]string{
		"urn:example:loa3": "acr_values entry urn:example:loa3 is not advertised in acr_values_supported",
		`a"b`:              unnamed,
		`a\b`:              unnamed,
		"a\nb":             unnamed,
		"a\x7fb":           unnamed,
		"é":                unnamed,
	} {
		if got := authorize.ACRValueUnsupportedDescription(value); got != want {
			t.Errorf("ACRValueUnsupportedDescription(%q) = %q, want %q", value, got, want)
		}
	}
}
