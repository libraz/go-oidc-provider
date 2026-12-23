package scenarios_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/op/audit"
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
			f.faults.arm("client.get", errors.New(storeFaultText))
			resp := f.get(t, "/end_session?client_id="+clientID, "")
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("answer = %d, want 503", resp.StatusCode)
			}
			requireServerErrorEvent(t, f.events, "end_session", "client_lookup", "", true)
			requireOwnEvent(t, f.events, audit.LogoutClientLookupFailed, "store_unavailable")
		})
	}
}
