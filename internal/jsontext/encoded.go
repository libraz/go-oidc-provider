package jsontext

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// CheckEncoded returns an error unless v passes [Encode] with a JSON that has
// no NUL character in a string.
func CheckEncoded(v any) error {
	text, err := Encode(v)
	if err != nil {
		return err
	}
	if holdsNUL(text) {
		return errors.New("jsontext: a string holds a NUL character")
	}
	return nil
}

// Encode returns the JSON of v, or an error unless [json.Marshal] gives one
// that passes [IsUnicode]. It judges the JSON, so types that write their own
// are covered. A panic of one is an error too.
func Encode(v any) (text []byte, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			text, err = nil, fmt.Errorf("jsontext: encoding panicked: %v", rec)
		}
	}()
	text, err = json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("jsontext: encode: %w", err)
	}
	if !IsUnicode(text) {
		return nil, errors.New("jsontext: a string is not Unicode text")
	}
	return text, nil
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
