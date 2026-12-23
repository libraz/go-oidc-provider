package httpx_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/httpx"
)

func TestEchoValue(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"":                             "",
		"RS256":                        "RS256",
		"a b!#[]^~":                    "a b!#[]^~",
		"\u9375-1":                     "?-1",
		`a"b\c`:                        "a?b?c",
		"a\r\nb\x01\x7f":               "a??b??",
		"\xff":                         "?",
		strings.Repeat("a", 64):        strings.Repeat("a", 64),
		strings.Repeat("a", 65):        strings.Repeat("a", 61) + "...",
		strings.Repeat("\u9375", 5000): strings.Repeat("?", 61) + "...",
	} {
		if got := httpx.EchoValue(in); got != want {
			t.Errorf("EchoValue(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestEchoValue_EveryRune compares the function with the RFC 6749 §5.2 ranges
// for each code point up to U+3000.
func TestEchoValue_EveryRune(t *testing.T) {
	t.Parallel()

	for r := rune(0); r <= 0x3000; r++ {
		allowed := r >= 0x20 && r <= 0x21 || r >= 0x23 && r <= 0x5B || r >= 0x5D && r <= 0x7E
		want := "?"
		if allowed {
			want = string(r)
		}
		if got := httpx.EchoValue(string(r)); got != want {
			t.Errorf("EchoValue(%U) = %q, want %q", r, got, want)
		}
	}
}

func TestWriteError_RemovesControlCharactersOnly(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"plain text":                   "plain text",
		"\u8a8d\u53ef \"x\" \\ \u00a7": "\u8a8d\u53ef \"x\" \\ \u00a7",
		"one\r\ntwo\tthree":            "one  two three",
		"a\x00b\x01c\x1bd\x7fe":        "abcde",
		"a\u0085b\u009bc":              "a bc",
		"a\u2028b\u2029c":              "a b c",
	} {
		rec := httptest.NewRecorder()
		if err := httpx.WriteError(rec, http.StatusBadRequest, "invalid_request", in); err != nil {
			t.Fatalf("WriteError(%q): %v", in, err)
		}
		var body httpx.ErrorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode body for %q: %v", in, err)
		}
		if body.ErrorDescription != want {
			t.Errorf("description for %q = %q, want %q", in, body.ErrorDescription, want)
		}
	}
}
