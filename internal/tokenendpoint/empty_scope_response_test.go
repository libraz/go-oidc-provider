package tokenendpoint_test

import (
	"net/http"
	"net/url"
	"testing"
)

// TestClientCredentials_ScopelessResponseOmitsScope pins the RFC 6749 §3.3
// grammar: a scope value holds at least one token, so a token issued with
// no scope is answered without the member rather than with "".
func TestClientCredentials_ScopelessResponseOmitsScope(t *testing.T) {
	t.Parallel()
	f := newClientCredsFixture(t)
	client, secret := clientCredsClientWithResources(t, f.prov, "client-cc-scopeless", []string{"openid"}, nil)

	resp := f.post(t, url.Values{"grant_type": {"client_credentials"}}, client.ID, secret)
	defer resp.Body.Close()
	body := decodeJSON(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%v", resp.StatusCode, body)
	}
	if scope, present := body["scope"]; present {
		t.Errorf("scope = %q, want the member omitted", scope)
	}
}
