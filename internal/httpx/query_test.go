package httpx_test

import (
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/httpx"
)

func TestAppendQuery(t *testing.T) {
	t.Parallel()

	code := url.Values{"code": {"c 1"}}
	for _, tc := range []struct {
		name, raw string
		params    url.Values
		want      string
	}{
		{"empty", "", code, "code=c+1"},
		{"keeps order and encoding", "z=%20&a=1", code, "z=%20&a=1&code=c+1"},
		{"keeps a pair ParseQuery rejects", "a;b=1&c=%zz", code, "a;b=1&c=%zz&code=c+1"},
		{"replaces the same name", "code=old&%63ode=old&x=1", code, "x=1&code=c+1"},
		{"no params", "a;b", nil, "a;b"},
	} {
		if got := httpx.AppendQuery(tc.raw, tc.params); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

// Only the query changes: a registered or configured URL is compared as
// written, so its path keeps characters Go's printer would escape.
func TestAddQuery(t *testing.T) {
	t.Parallel()

	code := url.Values{"code": {"c 1"}}
	for _, tc := range []struct {
		name, raw string
		params    url.Values
		want      string
	}{
		{"no query", "https://a.example/cb", code, "https://a.example/cb?code=c+1"},
		{"bare host", "https://a.example", code, "https://a.example?code=c+1"},
		{"bare question mark", "https://a.example/cb?", code, "https://a.example/cb?code=c+1"},
		{"path that is not ASCII", "https://a.example/日本", code, "https://a.example/日本?code=c+1"},
		{"path with a quote", `https://a.example/a"b`, code, `https://a.example/a"b?code=c+1`},
		{"lower-case escape", "https://a.example/%e6%2f", code, "https://a.example/%e6%2f?code=c+1"},
		{"upper-case scheme and host", "HTTPS://A.example/cb", code, "HTTPS://A.example/cb?code=c+1"},
		{"query and fragment", "https://a.example/cb?z=%20&code=old#f?g=1#h", code, "https://a.example/cb?z=%20&code=c+1#f?g=1#h"},
		{"question mark in the fragment only", "https://a.example/cb#f?g=1", code, "https://a.example/cb?code=c+1#f?g=1"},
		{"no params", "https://a.example/日本?#", nil, "https://a.example/日本?#"},
	} {
		if got := httpx.AddQuery(tc.raw, tc.params); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}
