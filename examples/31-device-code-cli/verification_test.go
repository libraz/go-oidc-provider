//go:build example

package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// TestRenderShowsForeignTextWithoutDirectionControls pins how the page shows
// the client's ID and a code taken from the URL. Only the hidden field, which
// nobody reads, carries the code as it came.
func TestRenderShowsForeignTextWithoutDirectionControls(t *testing.T) {
	t.Parallel()
	const sent, shown = "AB\u202EDC", "AB\uFFFDDC"

	for name, tc := range map[string]struct {
		view pageView
		want string
	}{
		"decision, client": {pageView{CSRF: "t", ClientID: sent, UserCode: "ABCD"}, "<b>" + shown + "</b>"},
		"decision, code":   {pageView{CSRF: "t", ClientID: "tv", UserCode: sent}, "<b>" + shown + "</b>"},
		"code form":        {pageView{CSRF: "t", UserCode: sent}, `name="user_code" value="` + shown + `"`},
		"login form":       {pageView{UserCode: sent}, `type="hidden" name="user_code" value="` + sent + `"`},
	} {
		rec := httptest.NewRecorder()
		render(rec, tc.view)
		if page := rec.Body.String(); !strings.Contains(page, tc.want) {
			t.Errorf("%s: the page lacks %q:\n%s", name, tc.want, page)
		}
	}
}
