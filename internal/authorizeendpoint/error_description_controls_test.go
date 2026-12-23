//nolint:testpackage // white-box: the emit and render helpers are unexported.
package authorizeendpoint

import (
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/interaction"
)

// The description keeps its letters and quotes on every transport; only the
// control characters go.
const (
	controlsDescription = "\u8a8d\u53ef \"x\"\nnext\x01\u009b line"
	cleanedDescription  = "\u8a8d\u53ef \"x\" next line"
)

func TestEmitAuthorizeError_RemovesControlCharacters(t *testing.T) {
	t.Parallel()

	f := newJARMTestFixture(t, false, false)
	emit := func(mode string) *httptest.ResponseRecorder {
		return dispatchError(f, f.authorizeRequest(mode), errAccessDenied, controlsDescription)
	}
	query := func(w *httptest.ResponseRecorder) url.Values {
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatalf("Location: %v", err)
		}
		return u.Query()
	}

	if got := query(emit("query")).Get("error_description"); got != cleanedDescription {
		t.Errorf("query: error_description = %q, want %q", got, cleanedDescription)
	}
	if body := html.UnescapeString(emit("form_post").Body.String()); !strings.Contains(body, cleanedDescription) {
		t.Errorf("form_post: body lacks %q:\n%s", cleanedDescription, body)
	}

	parts := strings.Split(query(emit("query.jwt")).Get("response"), ".")
	if len(parts) != 3 {
		t.Fatalf("query.jwt: response has %d parts, want a compact JWS", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("query.jwt: payload: %v", err)
	}
	var claims struct {
		Description string `json:"error_description"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("query.jwt: claims: %v", err)
	}
	if claims.Description != cleanedDescription {
		t.Errorf("query.jwt: error_description = %q, want %q", claims.Description, cleanedDescription)
	}
}

func TestRenderBrowserError_RemovesControlCharacters(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/oidc/auth", http.NoBody)
	r.Header.Set("Accept", "text/html")
	renderBrowserError(rec, r, interaction.HTMLDriver{}, http.StatusBadRequest, errInvalidRequest, controlsDescription, "")
	if body := html.UnescapeString(rec.Body.String()); !strings.Contains(body, cleanedDescription) {
		t.Errorf("page lacks %q:\n%s", cleanedDescription, body)
	}
}
