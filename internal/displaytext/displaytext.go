// Package displaytext prepares text a client or a request supplied for a page
// the OP renders. The explicit direction controls (U+202A-U+202E and
// U+2066-U+2069) reorder what a reader sees, so they are never shown raw. The
// marks U+200E, U+200F and U+061C stay: right-to-left names need them.
//
// The results are for display only and are not escaped for HTML.
package displaytext

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

const replacement = "\uFFFD"

func isDirectionControl(r rune) bool {
	return r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069
}

// HasDirectionControl reports whether s holds an explicit direction control.
func HasDirectionControl(s string) bool {
	return strings.ContainsFunc(s, isDirectionControl)
}

// Plain returns s with each direction control replaced by U+FFFD.
func Plain(s string) string {
	return strings.Map(func(r rune) rune {
		if isDirectionControl(r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

// JSON returns encoded, a JSON text, with each direction control written as
// its \uXXXX escape. The text still decodes to the same value.
func JSON(encoded string) string {
	if !HasDirectionControl(encoded) {
		return encoded
	}
	var b strings.Builder
	for _, r := range encoded {
		if isDirectionControl(r) {
			fmt.Fprintf(&b, `\u%04X`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Members returns a copy of a decoded JSON object with [Plain] applied to
// every member name and string at any depth. No member is dropped: a name
// that would repeat another gets U+FFFD appended.
func Members(object map[string]any) map[string]any {
	if object == nil {
		return nil
	}
	out := make(map[string]any, len(object))
	var renamed []string
	for _, name := range slices.Sorted(maps.Keys(object)) {
		if Plain(name) != name {
			renamed = append(renamed, name)
			continue
		}
		out[name] = value(object[name])
	}
	for _, name := range renamed {
		shown := Plain(name)
		for _, taken := out[shown]; taken; _, taken = out[shown] {
			shown += replacement
		}
		out[shown] = value(object[name])
	}
	return out
}

func value(v any) any {
	switch v := v.(type) {
	case string:
		return Plain(v)
	case map[string]any:
		return Members(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = value(item)
		}
		return out
	default:
		return v
	}
}
