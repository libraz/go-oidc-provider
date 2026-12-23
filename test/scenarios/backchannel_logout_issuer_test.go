package scenarios_test

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestBackchannelLogout_TokenNamesTheConfiguredIssuer pins that a logout token
// names an issuer whose path is not ASCII byte for byte, because the relying
// party compares it with the one it is configured with.
//
// Spec: OIDC Back-Channel Logout 1.0 §2.6.
func TestBackchannelLogout_TokenNamesTheConfiguredIssuer(t *testing.T) {
	t.Parallel()

	const (
		issuer      = "https://idp.testkit.invalid/日本"
		clientID    = "rp-bcl-issuer"
		redirectURI = "https://rp-bcl-issuer.testkit.invalid/callback"
	)
	tk := newBCLProvider(t, scenariokit.NewAuditCapture(), testkit.WithIssuer(issuer))
	// The shared helpers know only the paths of an issuer without one.
	tk.Server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = "/日本" + r.URL.Path
		rec := httptest.NewRecorder()
		tk.OP.ServeHTTP(rec, r)
		maps.Copy(w.Header(), rec.Header())
		if location := rec.Header().Get("Location"); location != "" {
			w.Header().Set("Location", strings.TrimPrefix(location, "/%e6%97%a5%e6%9c%ac"))
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
	rp := newBCLStubRP(t, http.StatusOK)
	registerBCLClient(t, tk, clientID, redirectURI, rp.uri())
	browser := newBCLBrowser(t, tk)
	endSessionAndDrain(t, tk, browser, establishBCLGrant(t, tk, browser, clientID, redirectURI))

	tokens := rp.received()
	if len(tokens) != 1 {
		t.Fatalf("logout tokens received = %d, want 1", len(tokens))
	}
	if iss, _ := scenariokit.DecodeJWSClaims(t, tokens[0])["iss"].(string); iss != issuer {
		t.Errorf("iss = %q, want %q", iss, issuer)
	}
}
