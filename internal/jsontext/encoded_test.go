package jsontext_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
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

func TestFixEncoded_Judges(t *testing.T) {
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
		if _, err := jsontext.FixEncoded(map[string]any{"v": tc.in}); (err == nil) != tc.ok {
			t.Errorf("%s: FixEncoded = %v, want ok = %v", name, err, tc.ok)
		}
	}
}

// marshaler answers with its own fields.
type marshaler struct {
	raw   string
	err   error
	fault any
}

func (m marshaler) MarshalJSON() ([]byte, error) {
	if m.fault != nil {
		panic(m.fault)
	}
	return []byte(m.raw), m.err
}

type opaqueError struct{ inner error }

func (e opaqueError) Error() string { return "own: " + e.inner.Error() }

// TestEncode_ErrorNamesOnlyTheType pins that the error repeats nothing that
// came out of a value or of the code encoding it, since the caller logs it.
func TestEncode_ErrorNamesOnlyTheType(t *testing.T) {
	t.Parallel()

	const value = "090-1234-5678"
	_, number := json.Marshal(json.Number(value))
	var small int8
	overflow := json.Unmarshal([]byte("9012345678"), &small)
	for name, tc := range map[string]struct {
		in   any
		want string
	}{
		"invalid number":            {map[string]any{"a": json.Number(value)}, "type"},
		"raw JSON, broken":          {json.RawMessage(value), "type"},
		"raw JSON, not UTF-8":       {json.RawMessage("\"" + value + "\xff\""), "not Unicode text"},
		"NaN":                       {[]any{value, math.NaN()}, "type"},
		"type without JSON":         {[]any{value, make(chan int)}, "chan int"},
		"own broken JSON":           {[]any{marshaler{raw: value}}, "jsontext_test.marshaler"},
		"own error":                 {[]any{marshaler{err: errors.New(value)}}, "jsontext_test.marshaler"},
		"encoder's error":           {marshaler{err: number}, "jsontext_test.marshaler"},
		"encoder's error, %w":       {marshaler{err: fmt.Errorf("phone: %w", number)}, "jsontext_test.marshaler"},
		"encoder's error, %v":       {marshaler{err: fmt.Errorf("phone: %s", number.Error())}, "jsontext_test.marshaler"},
		"encoder's error, no chain": {marshaler{err: opaqueError{number}}, "jsontext_test.marshaler"},
		"encoder's error, joined":   {marshaler{err: errors.Join(errors.New("directory"), number)}, "jsontext_test.marshaler"},
		"decoder's error, two %w":   {marshaler{err: fmt.Errorf("%w: %w", errors.New("directory"), overflow)}, "jsontext_test.marshaler"},
		"panic, a text":             {marshaler{fault: value}, "type string"},
		"panic, an error":           {marshaler{fault: number}, "panicked"},
		"panic, a wrapped error":    {marshaler{fault: fmt.Errorf("phone: %w", number)}, "panicked"},
		"address of a wrong length": {net.IP(value), "net.IP"},
	} {
		_, err := jsontext.Encode(tc.in)
		if err == nil {
			t.Errorf("%s: Encode returned no error", name)
			continue
		}
		text := err.Error()
		if !strings.Contains(text, tc.want) || errors.Unwrap(err) != nil {
			t.Errorf("%s: Encode = %v, want %q and no error wrapped", name, err, tc.want)
		}
		for _, leaked := range []string{"1234", "9012345678", "phone", "directory", fmt.Sprintf("%x", value)} {
			if strings.Contains(text, leaked) {
				t.Errorf("%s: Encode = %v, which repeats %q", name, err, leaked)
			}
		}
	}
}

func TestFixEncoded_NamesTheClaim(t *testing.T) {
	t.Parallel()

	if _, err := jsontext.FixEncoded(nil); err != nil {
		t.Errorf("no claims: %v", err)
	}
	if _, err := jsontext.FixEncoded(map[string]any{"a": "text", "b": []int{1}}); err != nil {
		t.Errorf("usable claims: %v", err)
	}
	_, err := jsontext.FixEncoded(map[string]any{"a": "text", "phone": json.Number("090-1234-5678"), "z": 1})
	if err == nil || !strings.Contains(err.Error(), `"phone"`) || strings.Contains(err.Error(), "1234") {
		t.Errorf("FixEncoded = %v, want one that names the claim and not its value", err)
	}
	if _, err := jsontext.FixEncoded(map[string]any{"a\x00": "text"}); err == nil {
		t.Error("a name with a NUL character passes")
	}
}

// TestFixEncoded_KeepsTheBytes pins that the fixed claims encode to the bytes of the claims,
// and that a value a claims request is compared with keeps its Go type.
func TestFixEncoded_KeepsTheBytes(t *testing.T) {
	t.Parallel()

	claims := map[string]any{
		"text": "<&> \xff \u2028 日本", "numbers": []any{1, 1.0, 1e21, int64(1) << 60, json.Number("1.50"), nil, true},
		"raw": json.RawMessage(`{ "z":1, "a" : [ 1.0, "<" ] }`), "own": marshaler{raw: `{ "b" : 1.0, "a":"<&>é" }`},
		"map": map[int]string{10: "a", 9: "b"}, "bytes": []byte("abc"), "holder": &holder{Text: textByPointer{"<"}},
		"mixed": map[string]any{"b": marshaler{raw: "1"}, "a": "<"}, "null": (*holder)(nil),
		"list": []any{"<", marshaler{raw: "1"}},
	}
	fixed, err := jsontext.FixEncoded(claims)
	if err != nil {
		t.Fatalf("FixEncoded: %v", err)
	}
	want, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if got, err := json.Marshal(fixed); err != nil || !bytes.Equal(got, want) {
		t.Errorf("fixed claims = %s, %v\nwant %s", got, err, want)
	}
	for name, v := range fixed {
		_, raw := v.(json.RawMessage)
		if plain := name == "text" || name == "numbers"; raw == plain {
			t.Errorf("%s: fixed to %T", name, v)
		}
	}
	if _, raw := claims["own"].(marshaler); !raw {
		t.Error("the claims of the caller changed")
	}
}
