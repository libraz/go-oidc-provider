// Package identifier holds the rules an opaque identifier, such as a subject
// or a client_id, has to meet before the OP stores or looks it up.
package identifier

import "strings"

// HasOuterSpace reports whether s begins or ends with a Unicode White_Space
// character. A store that compares with PAD SPACE, as MySQL's utf8mb4_bin
// does, treats "alice" and "alice " as one key, so the OP accepts neither
// padding nor its look-alikes. Space inside the identifier is not reported.
func HasOuterSpace(s string) bool {
	return strings.TrimSpace(s) != s
}
