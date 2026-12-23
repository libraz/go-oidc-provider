//nolint:testpackage // white-box: renderBrowserError is unexported.
package authorizeendpoint

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/httpx"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// failingErrorRenderer fails RenderError, after writing partial if set.
type failingErrorRenderer struct {
	legacyDriverNoErrorRenderer

	partial string
}

func (d failingErrorRenderer) RenderError(w http.ResponseWriter, _ *http.Request, p interaction.ErrorPrompt) error {
	if d.partial != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(p.Status)
		_, _ = io.WriteString(w, d.partial)
	}
	return errors.New("template failed")
}

// TestRenderBrowserError_FailedRenderer pins that the JSON envelope
// replaces a renderer that wrote nothing and is never appended to a page
// the renderer had already started.
func TestRenderBrowserError_FailedRenderer(t *testing.T) {
	t.Parallel()
	render := func(partial string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/oidc/auth", http.NoBody)
		r.Header.Set("Accept", "text/html")
		renderBrowserError(rec, r, failingErrorRenderer{partial: partial}, http.StatusBadRequest, "invalid_request", "bad", "")
		return rec
	}
	if got := render("<html><p>par").Body.String(); got != "<html><p>par" {
		t.Errorf("body = %q, want only what the renderer wrote", got)
	}
	rec := render("")
	if got := rec.Header().Get("Content-Type"); got != httpx.JSONContentType || rec.Code != http.StatusBadRequest {
		t.Errorf("untouched writer: status=%d Content-Type=%q, want the 400 JSON envelope", rec.Code, got)
	}
}
