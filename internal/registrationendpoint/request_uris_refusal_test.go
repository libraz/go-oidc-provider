package registrationendpoint_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

// TestRegister_RefusedRequestURINamesTheMember pins the answer a client gets
// for each way a request_uris entry can be wrong.
func TestRegister_RefusedRequestURINamesTheMember(t *testing.T) {
	t.Parallel()

	f := newFixture(t, op.DynamicRegistration{})
	for _, bad := range []string{
		"https://rp.example.com:0/r.jwt", "https://rp.example.com:65536/r.jwt", "http://rp.example.com/r.jwt",
		"/r.jwt", "https:///r.jwt", "https://u@rp.example.com/r.jwt", "https://日本.example/r.jwt", "https://rp.example.com/a b", "https://rp.example.com/r.jwt#",
	} {
		_, iat := f.issueIAT(t, op.InitialAccessTokenSpec{})
		resp := f.post(t, map[string]any{
			"redirect_uris": []string{"https://rp.example.com/cb"},
			"jwks_uri":      "https://rp.example.com/jwks",
			"request_uris":  []string{"https://rp.example.com/ok.jwt#hash", bad},
		}, iat)
		body := decodeBody(t, resp)
		_ = resp.Body.Close()
		description, _ := body["error_description"].(string)
		if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_client_metadata" || !strings.HasPrefix(description, "request_uris ") {
			t.Errorf("%s: %d %v, want 400 invalid_client_metadata naming request_uris", bad, resp.StatusCode, body)
		}
	}
}
