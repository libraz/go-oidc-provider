package httpx

import "strings"

const upperHex = "0123456789ABCDEF"

// IsURI reports whether s holds only what a URI can carry: ASCII without space,
// controls and "<>\^`{|}, and "%" only before two hex digits. That is RFC 3986,
// plus brackets in path and query, which browsers send as written.
func IsURI(s string) bool {
	for i := range len(s) {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
		} else if !isURIByte(s[i]) {
			return false
		}
	}
	return true
}

// EscapeURI percent-encodes each byte of raw that a URI cannot carry and keeps
// every other one, so a valid URI comes back unchanged. A
// browser would read some of them as another character, "\\" as "/". A bracket
// is encoded in the query only; elsewhere it may enclose an IPv6 host.
func EscapeURI(raw string) string {
	var b strings.Builder
	inQuery := false
	for i := range len(raw) {
		c := raw[i]
		inQuery = c == '?' || inQuery && c != '#'
		if (c == '%' || isURIByte(c)) && (!inQuery || c != '[' && c != ']') {
			b.WriteByte(c)
		} else {
			b.WriteString(string([]byte{'%', upperHex[c>>4], upperHex[c&0xf]}))
		}
	}
	return b.String()
}

func isURIByte(c byte) bool {
	return c > ' ' && c < 0x7f && !strings.ContainsRune("\"%<>\\^`{|}", rune(c))
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}
