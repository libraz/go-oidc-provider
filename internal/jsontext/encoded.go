package jsontext

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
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
// are covered. A panic of one is an error too. The error does not quote v; it
// keeps only what a type outside encoding/json says of itself.
func Encode(v any) (text []byte, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			text, err = nil, fmt.Errorf("jsontext: encoding panicked: %v", rec)
		}
	}()
	text, err = json.Marshal(v)
	if err != nil {
		return nil, encodeError(err)
	}
	if !IsUnicode(text) {
		return nil, errors.New("jsontext: a string is not Unicode text")
	}
	return text, nil
}

// encodeError returns err when its text is that of a type's own MarshalJSON,
// and a fixed reason when [encoding/json] wrote it: its messages quote the
// value, which can be personal data.
func encodeError(err error) error {
	own, inner := false, err
	var m *json.MarshalerError
	for errors.As(inner, &m) {
		own, inner = !fromEncodingJSON(m.Type), m.Err
	}
	var syntax *json.SyntaxError
	if errors.As(inner, &syntax) {
		return errors.New("jsontext: a type wrote invalid JSON")
	}
	for e := inner; e != nil; e = errors.Unwrap(e) {
		// Go 1.26 raises some of its errors without a type of their own.
		own = own && !fromEncodingJSON(reflect.TypeOf(e)) && !strings.HasPrefix(e.Error(), "json: ")
	}
	if !own {
		return errors.New("jsontext: a value cannot be encoded as JSON")
	}
	return fmt.Errorf("jsontext: encode: %w", err)
}

// fromEncodingJSON reports whether t belongs to [encoding/json] or a package
// below it.
func fromEncodingJSON(t reflect.Type) bool {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t != nil && strings.HasPrefix(t.PkgPath(), "encoding/json")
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
