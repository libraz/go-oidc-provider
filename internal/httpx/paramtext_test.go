package httpx_test

import (
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/httpx"
)

func TestWellFormedParameter(t *testing.T) {
	t.Parallel()
	for r := rune(0); r <= 0xa0; r++ {
		want := r >= 0x20 && r != 0x7f
		if got := httpx.WellFormedParameter("state", "a"+string(r)+"b"); got != want {
			t.Errorf("state with %U = %v, want %v", r, got, want)
		}
	}
	for _, tc := range []struct {
		name, value string
		want        bool
	}{
		{"state", "", true},
		{"state", "\u65e5\u672c \U0001F511", true},
		{"state", "a\xffb", false},
		{"state", "\xed\xa0\x80", false},
		{"state", `\u0000`, true},
		{"claims", "{\r\n\t\"id_token\": {}\n}", true},
		{"claims", `{"id_token":{"acr":{"values":["a\u0000"]}}}`, false},
		{"claims", `{"id_token":{"a\u0000":null}}`, false},
		{"claims", `{"a":"\\u0000"}`, true},
		{"claims", `{"a":"\\\u0000"}`, false},
		{"claims", "{\"a\":\"\xff\"}", false},
		{"claims", `{"a":"\u0009"}`, true},
		{"claims", `{"a":"\ud800"}`, false},
		{"claims", `{"a":"\ud83d\ude00"}`, true},
		{"state", `\ud800`, true},
		{"authorization_details", `[{"type":"x","n":{"\udc00":1}}]`, false},
		{"claims", `{"a":\u0000`, true},
		{"authorization_details", `[{"type":"x","n":[{"m":"\u0000"}]}]`, false},
		{"authorization_details", "[\n{\"type\":\"x\"}\n]", true},
		{"authorization_details", "[{\"type\":\"x\x00\"}]", false},
		{"claims", "{\"a\":\"\x01\"}", false},
		{"claims", "{\"a\":\"\x7f\"}", true},
		{"login_hint_token", "a.b.c", true},
		{"login_hint_token", "a.b\x01.c", false},
		{"login_hint_token", "a.b.c\n", false},
		{"subject_token", "a.b\r\n.c\n", true},
		{"subject_token", "a\x00", false},
		{"actor_token", "a\xff", false},
		{"actor_token", "a\tb", false},
		{"token", "a\x00\xff", true},
		{"client_secret", "a\x00\xff", true},
		{"client_assertion", "a.b.c\r\n", true},
		{"binding_message", "a\tb", true},
	} {
		if got := httpx.WellFormedParameter(tc.name, tc.value); got != tc.want {
			t.Errorf("%s = %q: got %v, want %v", tc.name, tc.value, got, tc.want)
		}
	}
}

func TestFirstMalformedParameter(t *testing.T) {
	t.Parallel()
	values := url.Values{"scope": {"openid"}, "resource": {"https://a", "https://b\n"}, "other": {"\x00"}}
	if name, ok := httpx.FirstMalformedParameter(values, []string{"scope", "resource", "absent"}); ok || name != "resource" {
		t.Errorf("got %q, %v; want the second resource value found", name, ok)
	}
	if name, ok := httpx.FirstMalformedParameter(values, []string{"scope", "absent"}); !ok {
		t.Errorf("a parameter not asked for was reported: %q", name)
	}
}
