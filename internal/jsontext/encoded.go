package jsontext

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// CheckEncoded returns an error unless [json.Marshal] gives v a JSON that
// passes [IsUnicode] and has no NUL character in a string. It judges the JSON,
// so types that write their own are covered. A panic of one is an error too.
func CheckEncoded(v any) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("jsontext: encoding panicked: %v", rec)
		}
	}()
	text, err := json.Marshal(v)
	switch {
	case err != nil:
		return fmt.Errorf("jsontext: encode: %w", err)
	case !IsUnicode(text):
		return errors.New("jsontext: a string is not Unicode text")
	case holdsNUL(text):
		return errors.New("jsontext: a string holds a NUL character")
	}
	return nil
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
