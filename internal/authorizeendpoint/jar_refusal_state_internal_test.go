package authorizeendpoint

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op/interaction"
)

type stateErrorDriver struct{ interaction.JSONDriver }

func (stateErrorDriver) RenderError(w http.ResponseWriter, _ *http.Request, p interaction.ErrorPrompt) error {
	w.WriteHeader(p.Status)
	_, err := io.WriteString(w, "["+p.State+"]")
	return err
}

// TestResolveJAR_RefusalLeavesOutMalformedState: the page for a refused
// request object gets the state only when it is text.
func TestResolveJAR_RefusalLeavesOutMalformedState(t *testing.T) {
	t.Parallel()

	for state, want := range map[string]string{
		"state-1": "[state-1]", "a\x00b": "[]", "a\nb": "[]", "a\xff": "[]",
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/oidc/auth", http.NoBody)
		r.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()
		_, _, handled := resolveJARRequestIfNeeded(w, r, resolveDeps(Deps{Driver: stateErrorDriver{}}), "rp",
			url.Values{"request": {"a.b.c"}, "state": {state}})
		if !handled || w.Code != http.StatusBadRequest || w.Body.String() != want {
			t.Errorf("state %q: handled=%v %d %q, want 400 %q", state, handled, w.Code, w.Body.String(), want)
		}
	}
}
