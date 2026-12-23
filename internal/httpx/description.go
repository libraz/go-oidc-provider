package httpx

import (
	"strings"
	"unicode"
)

const (
	// maxEchoBytes caps a request value named in a description, so that the
	// reason after it stays readable.
	maxEchoBytes = 64

	echoReplacement = '?'
	echoCutMark     = "..."
)

// EchoValue prepares a value taken from a request for an error_description.
// A character outside the RFC 6749 §5.2 set becomes "?", and a value longer
// than 64 bytes is cut and ends in "...". Every description that names a
// request value passes it through here.
func EchoValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() == maxEchoBytes {
			return b.String()[:maxEchoBytes-len(echoCutMark)] + echoCutMark
		}
		if !inDescriptionSet(r) {
			r = echoReplacement
		}
		b.WriteRune(r)
	}
	return b.String()
}

// inDescriptionSet reports whether RFC 6749 §5.2 allows r in an
// error_description: %x20-21 / %x23-5B / %x5D-7E.
func inDescriptionSet(r rune) bool {
	return r >= 0x20 && r <= 0x7E && r != '"' && r != '\\'
}

// StripControls removes the control characters and the line and paragraph
// separators from a description; one that breaks a line becomes a space.
// Every other character stays, because an embedder may write a description in
// its own language.
func StripControls(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\u2028', r == '\u2029':
			return ' '
		case !unicode.IsControl(r):
			return r
		case unicode.IsSpace(r):
			return ' '
		default:
			return -1
		}
	}, s)
}
