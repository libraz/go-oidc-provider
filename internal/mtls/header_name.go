package mtls

import (
	"fmt"
	"strings"
)

// CheckHeaderName refuses a certificate header name that is not an HTTP field
// name (RFC 9110 §5.1): no request can carry it, so every forwarded
// certificate would go unread.
func CheckHeaderName(name string) error {
	if name == "" || strings.ContainsFunc(name, func(r rune) bool { return !isTokenChar(r) }) {
		return fmt.Errorf("mtls: HeaderName %q is not a valid HTTP field name", name)
	}
	return nil
}

// isTokenChar reports whether r is a tchar of RFC 9110 §5.6.2.
func isTokenChar(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
		strings.ContainsRune("!#$%&'*+-.^_`|~", r)
}
