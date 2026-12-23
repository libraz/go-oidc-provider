package jar_test

import (
	"errors"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jar"
)

// TestMerge_ArrayOnlyForListParameters pins that only parameters whose wire
// form is a space-separated list may arrive as an array.
func TestMerge_ArrayOnlyForListParameters(t *testing.T) {
	t.Parallel()

	for name, list := range map[string]bool{
		"scope": true, "prompt": true, "acr_values": true, "ui_locales": true,
		"state": false, "nonce": false, "redirect_uri": false, "response_type": false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := jar.Merge(url.Values{"client_id": {"abc"}},
				objectWithClaims(map[string]any{name: []any{"a", "b"}}), jar.MergeObjectOnly)
			if !list {
				if !errors.Is(err, jar.ErrParse) {
					t.Fatalf("err=%v want ErrParse", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Merge: %v", err)
			}
			if got := out.Get(name); got != "a b" {
				t.Errorf("%s=%q want %q", name, got, "a b")
			}
		})
	}
}
