package parendpoint_test

import (
	"net/http"
	"testing"
)

// TestPushedRequest_UnsatisfiableSubjectRejected refuses at push time a
// request /authorize would refuse, before a request_uri is minted for it.
func TestPushedRequest_UnsatisfiableSubjectRejected(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	client, secret := f.confidentialClient(t)
	for name, tc := range map[string]struct {
		param, value string
		status       int
	}{
		"a sub to match":       {"claims", `{"id_token":{"sub":{"value":"user-1"}}}`, http.StatusCreated},
		"a sub not a string":   {"claims", `{"id_token":{"sub":{"value":1}}}`, http.StatusBadRequest},
		"a sub outside values": {"claims", `{"id_token":{"sub":{"value":"a","values":["b"]}}}`, http.StatusBadRequest},
		"an unverifiable hint": {"id_token_hint", "not-a-token", http.StatusBadRequest},
	} {
		form := goodAuthorizeForm(client.ID, client.RedirectURIs[0])
		form.Set(tc.param, tc.value)
		resp := f.post(t, form, client.ID, secret)
		body := decodeJSON(t, resp)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("%s: status=%d want %d (%v)", name, resp.StatusCode, tc.status, body)
		}
		if tc.status == http.StatusBadRequest && body["error"] != "invalid_request" {
			t.Errorf("%s: error=%v want invalid_request", name, body["error"])
		}
	}
}
