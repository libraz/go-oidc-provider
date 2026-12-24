package op_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestServeHTTP_LeavesThePatternToTheCaller reads r.Pattern after the call, as
// a middleware does that labels metrics or traces by route.
func TestServeHTTP_LeavesThePatternToTheCaller(t *testing.T) {
	t.Parallel()
	tk := testkit.NewProvider(t)
	for _, path := range []string{"/oidc/jwks", "/oidc/token"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://op.example"+path, http.NoBody)
		tk.OP.ServeHTTP(httptest.NewRecorder(), r)
		if r.Pattern != path {
			t.Errorf("Pattern after %s = %q, want the route", path, r.Pattern)
		}
	}
}
