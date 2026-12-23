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
