package httpx

import (
	"net/url"
	"strings"
)

// AddQuery adds params to the query of rawURL, see [AppendQuery]. Everything
// else keeps its bytes: whoever registered or configured the URL compares it
// as written, and a parse and print would escape its path anew.
func AddQuery(rawURL string, params url.Values) string {
	if len(params) == 0 {
		return rawURL
	}
	target, fragment, hasFragment := strings.Cut(rawURL, "#")
	target, query, _ := strings.Cut(target, "?")
	target += "?" + AppendQuery(query, params)
	if hasFragment {
		target += "#" + fragment
	}
	return target
}

// AppendQuery adds params to raw and returns the result. The pairs already in
// raw keep their bytes and order, including ones [url.ParseQuery] rejects; a
// pair whose name params also carries is replaced.
func AppendQuery(raw string, params url.Values) string {
	if len(params) == 0 {
		return raw
	}
	var kept []string
	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}
		name, _, _ := strings.Cut(pair, "=")
		if decoded, err := url.QueryUnescape(name); err == nil && params.Has(decoded) {
			continue
		}
		kept = append(kept, pair)
	}
	return strings.Join(append(kept, params.Encode()), "&")
}
