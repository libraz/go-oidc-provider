package sector

import (
	"errors"
	"testing"
)

// A redirect URI is compared with the document's entries, so none may be
// altered by the decoder.
func TestParseSectorDocument_RefusesNonUnicodeStrings(t *testing.T) {
	t.Parallel()

	for body, ok := range map[string]bool{
		`["https://rp.example/cb"]`:                            true,
		`["https://rp.example/\ud83d\ude00"]`:                  true,
		`["https://rp.example/cb","https://a.example/\ud800"]`: false,
		"[\"https://rp.example/\xff\"]":                        false,
	} {
		_, err := parseSectorDocument([]byte(body))
		if ok != (err == nil) || !ok && !errors.Is(err, ErrSectorMalformed) {
			t.Errorf("%q: %v, want accepted=%t", body, err, ok)
		}
	}
}
