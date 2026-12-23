package endsession_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestHandler_RefusesControlCharactersInParameters(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"client_id", "post_logout_redirect_uri", "state", "logout_hint", "ui_locales"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			for _, value := range []string{"a\x00", "a\n", "a\xff"} {
				h := newHarness(t)
				resp := h.doGET(t, url.Values{key: {value}}, "")
				body := readBody(t, resp)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "control character") {
					t.Errorf("%q: status = %d, want 400 for the character; body = %.300s", value, resp.StatusCode, body)
				}
			}
		})
	}
}
