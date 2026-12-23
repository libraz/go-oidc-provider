package jsontext_test

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/jsontext"
)

func TestIsUnicode(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		`{}`:                       true,
		`{"sub":"日本"}`:             true,
		`"\ud83d\ude00"`:           true,
		`"\uD83D\uDE00"`:           true,
		`"\\ud800"`:                true, // a backslash and text
		`"\\\\ud800"`:              true,
		`"\ufffd` + "\uFFFD" + `"`: true,
		`"\"\ud83d\ude00\"\\"`:     true,
		`"\ud800"`:                 false,
		`"\uDFFF"`:                 false,
		`"\\\ud800"`:               false,
		`"\udc00\ud800"`:           false,
		`"\ud800\ud83d\ude00"`:     false,
		`"\ud800x\udc00"`:          false,
		`"\ud800\u0041"`:           false,
		`"\ud800\\udc00"`:          false,
		`"\ud800","\udc00"`:        false,
		`{"\ud800":1}`:             false,
		`{"a":{"b":["\ud800"]}}`:   false,
		"\"\xff\"":                 false,
		"{\"\xc3\":1}":             false,
		"\"\xed\xa0\x80\"":         false, // a surrogate written as UTF-8
		`"\ud800`:                  false,
		`{"a":"b"} {"c":"\udc00"}`: false,
		`"\u00zz` + `\`:            true, // no JSON; the decoder refuses it
		`\ud800`:                   true,
	} {
		if got := jsontext.IsUnicode([]byte(text)); got != want {
			t.Errorf("IsUnicode(%q) = %t, want %t", text, got, want)
		}
	}
}

var escapes = regexp.MustCompile(`\\(?:u[0-9a-fA-F]{4}|.)`)

// FuzzIsUnicode compares the check with what the decoder does: JSON passes
// exactly when no replacement character comes out that was not written.
func FuzzIsUnicode(f *testing.F) {
	for _, seed := range []string{
		`{"sub":"\ud83d\ude00"}`, `["\ud800","\udc00"]`, `"\\ud800"`, `{"\udfff":"\ufffd"}`, "\"\xff\uFFFD\"", `"\\\ud800\u0041"`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, text []byte) {
		if !json.Valid(text) {
			return
		}
		written := bytes.Count(text, []byte("\uFFFD"))
		for _, e := range escapes.FindAll(text, -1) {
			if strings.EqualFold(string(e), `\ufffd`) {
				written++
			}
		}
		decoded := 0
		dec := json.NewDecoder(bytes.NewReader(text))
		dec.UseNumber()
		for {
			token, err := dec.Token()
			if err != nil {
				break
			}
			if s, ok := token.(string); ok {
				decoded += strings.Count(s, "\uFFFD")
			}
		}
		if got := jsontext.IsUnicode(text); got != (decoded == written) {
			t.Errorf("IsUnicode(%q) = %t; %d replacement characters written, %d decoded", text, got, written, decoded)
		}
	})
}

func BenchmarkIsUnicode(b *testing.B) {
	claims := []byte(`{"iss":"https://op.example.com","sub":"248289761001","aud":"client","exp":1735000000,"iat":1734990000,"jti":"` +
		strings.Repeat("a1B2", 60) + `"}`)
	b.SetBytes(int64(len(claims)))
	for b.Loop() {
		if !jsontext.IsUnicode(claims) {
			b.Fatal("refused")
		}
	}
}
