package scenarios_test

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestServerErrorEvent_LogoutClientLookup fails the client registry behind
// /end_session. The request was not judged, so the page does not call the
// client invalid, for a registered client_id and an unknown one alike.
func TestServerErrorEvent_LogoutClientLookup(t *testing.T) {
	t.Parallel()

	for _, clientID := range []string{"server-error-rp", "nobody"} {
		t.Run(clientID, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t)
			browser := f.browser(t)
			scenariokit.CompleteInteraction(t, browser, f.tk.Server.URL+f.interactionPath(t, browser),
				f.tk.Issuer, scenariokit.DefaultSubject).Body.Close()
			f.faults.arm("client.get", errors.New(storeFaultText))
			resp := f.visit(t, browser, "/oidc/end_session?client_id="+clientID)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("answer = %d, want 503", resp.StatusCode)
			}
			requireServerErrorEvent(t, f.events, "end_session", "client_lookup", "", true)
			requireOwnEvent(t, f.events, audit.LogoutClientLookupFailed, "store_unavailable")
			requireOwnEvent(t, f.events, audit.LogoutClientLookupFailed, "client_lookup")

			f.faults.arm("", nil)
			again := f.authorize(t, browser, url.Values{"prompt": {"none"}})
			defer again.Body.Close()
			requireRedirect(t, again, "", true) // the session outlived the failed logout
		})
	}
}
