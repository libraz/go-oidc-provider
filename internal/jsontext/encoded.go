package jsontext

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// FixEncoded returns a copy of claims with each value as [Fix] gives it, or an
// error unless each passes [Encode] with a JSON that has no NUL character in a
// string. The error names the claim.
func FixEncoded(claims map[string]any) (map[string]any, error) {
	fixed := maps.Clone(claims)
	for _, name := range slices.Sorted(maps.Keys(claims)) {
		text, err := Encode(claims[name])
		if err == nil && (holdsNUL(text) || strings.Contains(name, "\x00")) {
			err = errors.New("jsontext: a string holds a NUL character")
		}
		if err != nil {
			return nil, fmt.Errorf("claim %q: %w", name, err)
		}
		fixed[name] = Fix(claims[name], text)
	}
	return fixed, nil
}

// Fix returns what to encode in place of v, whose JSON is text. A value that
// may run code of its own becomes text, so that it cannot answer otherwise, or
// fail, the next time. A value [encoding/json] itself could have decoded stays,
// so that it still compares by its Go type.
func Fix(v any, text []byte) any {
	if isPlain(v) {
		return v
	}
	return json.RawMessage(text)
}

func isPlain(v any) bool {
	switch v := v.(type) {
	case nil, string, bool, json.Number, float32, float64,
		int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	case []any:
		return !slices.ContainsFunc(v, func(e any) bool { return !isPlain(e) })
	case map[string]any:
		for _, e := range v {
			if !isPlain(e) {
				return false
			}
		}
		return true
	}
	return false
}

// Encode returns the JSON of v, or an error unless [json.Marshal] gives one
// that passes [IsUnicode]. It judges the JSON, so types that write their own
// are covered. A panic of one is an error too. The error gives a fixed reason
// and the Go type that failed: any text raised while encoding v can quote v.
func Encode(v any) (text []byte, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			text, err = nil, fmt.Errorf("jsontext: encoding panicked with a value of type %T", rec)
		}
	}()
	text, err = json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("jsontext: a value of type %s cannot be encoded as JSON", failedType(err, v))
	}
	if !IsUnicode(text) {
		return nil, errors.New("jsontext: a string is not Unicode text")
	}
	return text, nil
}

// failedType names the type that [json.Marshal] blames in err, or that of v.
func failedType(err error, v any) string {
	var (
		marshaler *json.MarshalerError
		badType   *json.UnsupportedTypeError
		badValue  *json.UnsupportedValueError
	)
	switch {
	case errors.As(err, &marshaler) && marshaler.Type != nil:
		return marshaler.Type.String()
	case errors.As(err, &badType) && badType.Type != nil:
		return badType.Type.String()
	case errors.As(err, &badValue) && badValue.Value.IsValid():
		return badValue.Value.Type().String()
	}
	return fmt.Sprintf("%T", v)
}

// holdsNUL reports whether valid JSON holds a NUL character, which it can only
// spell as an escape.
func holdsNUL(text []byte) bool {
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' {
			continue
		}
		if bytes.HasPrefix(text[i:], []byte(`\u0000`)) {
			return true
		}
		i++ // the escaped character may be a backslash
	}
	return false
}
