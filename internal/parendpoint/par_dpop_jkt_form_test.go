package parendpoint_test

import (
	"net/http"
	"strings"
	"testing"
)

// The pushed request is held to the thumbprint rule of /authorize.
func TestPAR_RefusesADPoPJKTThatIsNoThumbprint(t *testing.T) {
	t.Parallel()

	f := newDPoPEnabledFixture(t)
	client, secret := f.confidentialClient(t)
	form := goodAuthorizeForm(client.ID, client.RedirectURIs[0])
	form.Set("dpop_jkt", strings.Repeat("j", 65))

	resp := f.post(t, form, client.ID, secret)
	defer func() { _ = resp.Body.Close() }()
	if body := decodeJSON(t, resp); resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Errorf("status = %d, body = %v; want 400 invalid_request", resp.StatusCode, body)
	}
}
