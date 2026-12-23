package endpointsupport

import (
	"strconv"
	"strings"
)

// PrefersJWT parses an Accept header and reports whether jwtType, the
// endpoint's JWT media type, is preferred over JSON. See RFC 7231 §5.3.2 for the precedence
// rules; the parser is intentionally shallow — full media-range
// matching is out of scope. The decision rule:
//
//   - An Accept entry naming the JWT media type with q>0 wins outright
//     when its q-value strictly exceeds the JSON entry's q.
//   - On a tie (equal q, including the all-defaults case where every
//     entry is q=1.0) the more specific JWT type is preferred over
//     "application/json" / "*/*".
//   - An empty / missing Accept defaults to JSON: the v1.0 posture only
//     emits JWT on an explicit ask.
//   - "*/*" alone is treated as "no opinion" and routes to JSON.
//   - q=0 on the JWT entry means "explicitly not acceptable" and
//     forces JSON regardless of what other entries say.
func PrefersJWT(accept, jwtType string) bool {
	if strings.TrimSpace(accept) == "" {
		return false
	}
	jwtQ := highestQ(accept, jwtType)
	if jwtQ <= 0 {
		return false
	}
	jsonQ := highestQ(accept, "application/json")
	if jsonQ < 0 {
		// JSON not mentioned at all: any positive JWT q wins.
		return true
	}
	// On equal q (including the all-defaults case where every entry
	// is q=1.0) the more specific JWT type is preferred over the
	// generic JSON media type.
	return jwtQ >= jsonQ
}

// highestQ returns the maximum q-value attached to mediaType across
// the comma-separated Accept entries, or -1 when mediaType is absent.
// A q=0 entry counts as "explicitly not acceptable" and is preserved
// in the return value so [PrefersJWT] can short-circuit.
func highestQ(accept, mediaType string) float64 {
	best := -1.0
	for _, entry := range strings.Split(accept, ",") {
		mt, q, ok := parseAcceptEntry(entry)
		if !ok || mt != mediaType {
			continue
		}
		if q > best {
			best = q
		}
	}
	return best
}

// parseAcceptEntry splits a single Accept header entry into its media
// type and q-value. Unparseable entries return ok=false so the caller
// can skip them; q defaults to 1.0 when the parameter is absent
// (RFC 7231 §5.3.1).
func parseAcceptEntry(entry string) (mediaType string, q float64, ok bool) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return "", 0, false
	}
	parts := strings.Split(entry, ";")
	mediaType = strings.ToLower(strings.TrimSpace(parts[0]))
	if mediaType == "" {
		return "", 0, false
	}
	q = 1.0
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if !strings.HasPrefix(strings.ToLower(p), "q=") {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(p[2:]), 64)
		if err != nil {
			continue
		}
		q = v
	}
	return mediaType, q, true
}
