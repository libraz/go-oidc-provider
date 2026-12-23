// Package jsontext checks the strings of JSON: of a text from outside before it
// is decoded, and of a value before the OP signs its JSON.
package jsontext

import (
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// IsUnicode reports whether every string of the JSON in text, member names
// included, stands for Unicode characters: text is UTF-8 (RFC 8259 §8.1) and
// no escape names half of a surrogate pair (§8.2). [encoding/json] decodes
// both to U+FFFD, so two different values would become one. Text that is no
// JSON is left to the decoder.
func IsUnicode(text []byte) bool {
	if !utf8.Valid(text) {
		return false
	}
	inString := false
	for i := 0; i < len(text); {
		switch c := text[i]; {
		case c == '"':
			inString = !inString
			i++
		case c != '\\' || !inString:
			i++
		default:
			n, ok := escapeLen(text[i:])
			if !ok {
				return false
			}
			i += n
		}
	}
	return true
}

// escapeLen returns the length of the escape text starts with, a surrogate
// pair counted as one; ok is false for half a pair.
func escapeLen(text []byte) (n int, ok bool) {
	unit, isUnit := utf16Unit(text)
	if !isUnit || !utf16.IsSurrogate(unit) {
		return 2, true
	}
	low, isUnit := utf16Unit(text[6:])
	return 12, isUnit && utf16.DecodeRune(unit, low) != utf8.RuneError
}

// utf16Unit reads the \uXXXX escape text starts with.
func utf16Unit(text []byte) (rune, bool) {
	if len(text) < 6 || text[0] != '\\' || text[1] != 'u' {
		return 0, false
	}
	unit, err := strconv.ParseUint(string(text[2:6]), 16, 16)
	return rune(unit), err == nil
}
