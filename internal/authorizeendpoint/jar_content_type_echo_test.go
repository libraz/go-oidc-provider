//nolint:testpackage // exercises the unexported request_uri fetch.
package authorizeendpoint

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The media type a request_uri host answers with is named in the allowed
// error characters and cut like any other outside value.
func TestFetchJARRequestURI_ContentTypeInDescription(t *testing.T) {
	t.Parallel()

	for name, contentType := range map[string]string{
		"quoted parameter": `text/html; charset="utf-8"`,
		"plain":            "text/html",
		"long":             "text/html; x=" + strings.Repeat("a", 4000),
	} {
		shown := map[string]string{
			"quoted parameter": "text/html; charset=", "plain": "text/html", "long": "text/html; x=" + strings.Repeat("a", 48) + "...",
		}[name]
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", contentType)
			}))
			defer srv.Close()

			uri := srv.URL + "/req"
			rec := httptest.NewRecorder()
			if _, ok := fetchJARRequestURI(rec, jarFetchRequest(), jarFetchDeps(true), fakeClient(uri), uri, ""); ok {
				t.Fatal("the response was accepted")
			}
			_, desc := decodeWireError(t, rec)
			if i := strings.IndexFunc(desc, func(r rune) bool { return r < 0x20 || r > 0x7E || r == '"' || r == '\\' }); i >= 0 {
				t.Errorf("error_description holds a barred character at byte %d: %.120q", i, desc)
			}
			if !strings.Contains(desc, shown) || strings.Contains(desc, strings.Repeat("a", 49)) {
				t.Errorf("error_description = %.200q, want the media type %q, cut at 64 bytes", desc, shown)
			}
			if len(desc) > 200 {
				t.Errorf("error_description is %d bytes long", len(desc))
			}
		})
	}
}
