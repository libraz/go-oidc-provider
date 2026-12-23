//nolint:testpackage // drives the shared error renderer directly.
package authorizeendpoint

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/op/interaction"
)

type pageErrorDriver struct{ interaction.JSONDriver }

func (pageErrorDriver) RenderError(w http.ResponseWriter, _ *http.Request, p interaction.ErrorPrompt) error {
	w.WriteHeader(p.Status)
	_, err := io.WriteString(w, "<p>"+p.Code+"</p>")
	return err
}

// TestRenderBrowserError_IsNeverStored: 405 and 414 are cacheable by default,
// so an error page must say no-store whoever rendered it.
func TestRenderBrowserError_IsNeverStored(t *testing.T) {
	t.Parallel()

	for _, accept := range []string{"text/html", "application/json"} {
		for _, status := range []int{http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusRequestURITooLong} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/oidc/auth", http.NoBody)
			r.Header.Set("Accept", accept)
			w := httptest.NewRecorder()
			renderBrowserError(w, r, pageErrorDriver{}, status, errInvalidRequest, "refused", "state-1")
			if w.Code != status {
				t.Errorf("%s: status=%d want %d", accept, w.Code, status)
			}
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("%s %d: Cache-Control=%q want no-store", accept, status, got)
			}
		}
	}
}
