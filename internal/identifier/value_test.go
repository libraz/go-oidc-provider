package identifier_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/identifier"
)

type labelled string

func (l labelled) MarshalText() ([]byte, error) { return []byte("x" + string(l)), nil }

func TestTextValue(t *testing.T) {
	t.Parallel()
	type member struct {
		Name   string
		Hidden string `json:"-"`
		inner  string
	}
	loop := map[string]any{}
	loop["self"] = loop
	bad := "a\xff"
	for name, tc := range map[string]struct {
		in   any
		want bool
	}{
		"nil":                                 {nil, true},
		"text":                                {"日本", true},
		"written replacement":                 {"\uFFFD", true},
		"numbers and booleans":                {[]any{1, 2.5, true, json.Number("7")}, true},
		"bytes, sent as base64":               {[]byte{0xff, 0}, true},
		"time":                                {time.Unix(0, 0), true},
		"nil pointer":                         {(*member)(nil), true},
		"raw JSON":                            {json.RawMessage(`{"a":["b"]}`), true},
		"members that are not sent":           {member{Name: "a", Hidden: bad, inner: bad}, true},
		"not UTF-8":                           {bad, false},
		"NUL":                                 {"a\x00", false},
		"name":                                {map[string]any{bad: 1}, false},
		"value in a nested list":              {map[string]any{"a": []any{map[string]any{"b": bad}}}, false},
		"typed list":                          {[]string{"a", bad}, false},
		"typed map":                           {map[string]string{"a": bad}, false},
		"member":                              {&member{Name: bad}, false},
		"text marshaler":                      {labelled("\xff"), false},
		"raw JSON that is not UTF-8":          {json.RawMessage("\"\xff\""), false},
		"raw JSON with a NUL":                 {json.RawMessage(`{"a":"\u0000"}`), false},
		"raw JSON with half a surrogate pair": {json.RawMessage(`"\ud800"`), false},
		"a value that contains itself":        {loop, false},
	} {
		if got := identifier.TextValue(tc.in); got != tc.want {
			t.Errorf("%s: TextValue = %v, want %v", name, got, tc.want)
		}
	}
}
