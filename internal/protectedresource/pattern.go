package protectedresource

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ErrUnservablePath reports a resource whose metadata path no request can
// reach through [http.ServeMux].
var ErrUnservablePath = errors.New("protectedresource: metadata path cannot be served")

// MetadataPath returns the RFC 9728 §3.1 request path of the metadata for
// resource: the well-known prefix with the path of the canonical resource
// identifier appended, so the document, its URL and "aud" agree. The path
// is percent-encoded and in one spelling per segment, so it is safe as a
// ServeMux pattern and equal for resources that would share a route.
func MetadataPath(resource string) (string, error) {
	u, err := url.Parse(canonicalResource(resource))
	if err != nil {
		return "", fmt.Errorf("protectedresource: parse resource: %w", err)
	}
	escaped := strings.TrimRight(u.EscapedPath(), "/")
	if escaped == "" {
		return WellKnownPrefix, nil
	}
	if !strings.HasPrefix(escaped, "/") {
		return "", fmt.Errorf("%w: %q is not absolute", ErrUnservablePath, escaped)
	}
	segments := strings.Split(escaped[1:], "/")
	for i, segment := range segments {
		plain, err := url.PathUnescape(segment)
		if err != nil {
			return "", fmt.Errorf("protectedresource: resource path: %w", err)
		}
		// ServeMux redirects these to a cleaned path before matching.
		if plain == "" || plain == "." || plain == ".." {
			return "", fmt.Errorf("%w: segment %q", ErrUnservablePath, segment)
		}
		segments[i] = url.PathEscape(plain)
	}
	return WellKnownPrefix + "/" + strings.Join(segments, "/"), nil
}
