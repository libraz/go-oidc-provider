package jsontext_test

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/jsontext"
)

type textByValue string

func (s textByValue) MarshalText() ([]byte, error) { return []byte(s), nil }

type textByPointer struct{ s string }

func (p *textByPointer) MarshalText() ([]byte, error) { return []byte(p.s), nil }

type jsonByPointer struct{ raw string }

func (p *jsonByPointer) MarshalJSON() ([]byte, error) { return []byte(p.raw), nil }

type panicking struct{}

func (panicking) MarshalJSON() ([]byte, error) { panic("boom") }

type embedded struct{ Name string }

type holder struct {
	embedded
	Text   textByPointer
	Hidden string `json:"-"`
	inner  string
}

func TestCheckEncoded(t *testing.T) {
	t.Parallel()

	const bad = "a\xff"
	loop := map[string]any{}
	loop["self"] = loop
	for name, tc := range map[string]struct {
		in any
		ok bool
	}{
		"nil":                               {nil, true},
		"text":                              {"日本 \uFFFD", true},
		"backslash before an escape":        {`a\u0000 \ud800`, true},
		"numbers and booleans":              {[]any{1, 2.5, true, json.Number("7")}, true},
		"bytes, sent as base64":             {[]byte{0xff, 0}, true},
		"time":                              {time.Unix(0, 0), true},
		"nil pointer":                       {(*holder)(nil), true},
		"members that are not sent":         {&holder{Hidden: "\x00", inner: "\x00"}, true},
		"invalid byte the encoder replaces": {map[string]any{bad: []string{bad}}, true},
		"replaced in a text marshaler":      {textByValue(bad), true},
		"raw JSON":                          {json.RawMessage(`{"a":["\u65e5\ufffd"]}`), true},
		"raw JSON, escaped backslash":       {json.RawMessage(`"\\u0000\\ud800"`), true},
		"NUL":                               {"a\x00", false},
		"NUL after a backslash":             {"\\\x00", false},
		"NUL in a name":                     {map[string]any{"a\x00": 1}, false},
		"NUL in a nested list":              {map[string]any{"a": []any{map[string]any{"b": "\x00"}}}, false},
		"NUL in a promoted member":          {holder{embedded: embedded{"\x00"}}, false},
		"NUL of a text marshaler":           {&holder{Text: textByPointer{"\x00"}}, false},
		"NUL of a JSON marshaler":           {&jsonByPointer{`"\u0000"`}, false},
		"JSON marshaler, not UTF-8":         {&jsonByPointer{"\"\xff\""}, false},
		"raw JSON, not UTF-8":               {json.RawMessage("\"\xff\""), false},
		"raw JSON, half a surrogate pair":   {json.RawMessage(`"\ud800"`), false},
		"a value that contains itself":      {loop, false},
		"no JSON form":                      {math.NaN(), false},
		"a marshaler that panics":           {map[string]any{"a": panicking{}}, false},
	} {
		if err := jsontext.CheckEncoded(tc.in); (err == nil) != tc.ok {
			t.Errorf("%s: CheckEncoded = %v, want ok = %v", name, err, tc.ok)
		}
	}
}

// marshaler answers with its own fields.
type marshaler struct {
	raw string
	err error
}

func (m marshaler) MarshalJSON() ([]byte, error) { return []byte(m.raw), m.err }

// TestEncode_ErrorDoesNotQuoteTheValue pins that no error the encoder raises on
// a value repeats it, since the caller logs the error. What a type's own
// MarshalJSON says is kept.
func TestEncode_ErrorDoesNotQuoteTheValue(t *testing.T) {
	t.Parallel()

	const value = "090-1234-5678"
	nested := func(v any) (any, error) { return json.Marshal(v) }
	_, numberErr := nested(json.Number(value))
	for name, tc := range map[string]struct {
		in   any
		want string
	}{
		"invalid number":              {map[string]any{"a": json.Number(value)}, "cannot be encoded"},
		"raw JSON, broken":            {json.RawMessage(value), "invalid JSON"},
		"raw JSON, not UTF-8":         {json.RawMessage("\"" + value + "\xff\""), "not Unicode text"},
		"number outside JSON":         {[]any{value, math.Inf(1)}, "cannot be encoded"},
		"type without JSON":           {[]any{value, make(chan int)}, "cannot be encoded"},
		"marshaler of broken JSON":    {marshaler{raw: value}, "invalid JSON"},
		"marshaler passing one on":    {marshaler{err: numberErr}, "cannot be encoded"},
		"marshaler with its own text": {marshaler{err: errors.New("directory offline")}, "directory offline"},
		"marshaler that panics":       {panicking{}, "boom"},
	} {
		_, err := jsontext.Encode(tc.in)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "1234") {
			t.Errorf("%s: Encode = %v, want %q without the value", name, err, tc.want)
		}
	}
}
