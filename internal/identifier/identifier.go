// Package identifier holds the rules an opaque identifier, such as a subject
// or a client_id, has to meet before the OP stores or looks it up.
package identifier

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// MaxLen is the longest identifier the OP accepts, in characters: the
// VARCHAR(255) the sql store adapter keys its MySQL tables by.
const MaxLen = 255

// Fits reports whether every shipped store keeps s unchanged in a column of
// limit characters: s is no longer than that, is valid UTF-8 and has no NUL
// byte, which PostgreSQL refuses.
func Fits(s string, limit int) bool {
	return Text(s) && utf8.RuneCountInString(s) <= limit
}

// Text reports whether s is valid UTF-8 without a NUL byte. Of what fails it,
// PostgreSQL refuses even a lookup.
func Text(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// Storable reports whether s fits an identifier column, see [Fits] and
// [MaxLen]. No record can exist under an identifier that does not.
func Storable(s string) bool {
	return Fits(s, MaxLen)
}

// StorableAuthContext reports whether an acr and every amr value beside it are
// [Storable].
func StorableAuthContext(acr string, amr []string) bool {
	return Storable(acr) && !slices.ContainsFunc(amr, func(v string) bool { return !Storable(v) })
}

// Acceptable reports whether the OP may take s as a new identifier: it is
// [Storable] and has no outer white space. Whether s may be empty is the
// caller's rule.
func Acceptable(s string) bool {
	return Storable(s) && !HasOuterSpace(s)
}

// HasOuterSpace reports whether s begins or ends with a Unicode White_Space
// character. A store that compares with PAD SPACE, as MySQL's utf8mb4_bin
// does, treats "alice" and "alice " as one key, so the OP accepts neither
// padding nor its look-alikes. Space inside the identifier is not reported.
func HasOuterSpace(s string) bool {
	return strings.TrimSpace(s) != s
}
