package devicecodeendpoint_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/store"
)

// The two verification URLs of one answer never differ in how the path is
// spelled: the complete one is the plain one plus user_code.
func TestDeviceAuthorization_CompleteURIKeepsTheConfiguredBytes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ base, sep string }{
		{"https://login.example/日本/device", "?"},
		{`https://login.example/a"b/device`, "?"},
		{"https://login.example/%e6%97%a5/device?z=%20&a=1", "&"},
	} {
		t.Run(tc.base, func(t *testing.T) {
			t.Parallel()
			_, deps := newFixture(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), store.Client{
				ID: "device-client", PublicClient: true, TokenEndpointAuthMethod: "none",
				GrantTypes: []string{grant.DeviceCode.String()}, Scopes: []string{"openid"},
			})
			deps.VerificationURI = tc.base
			rec := postForm(t, deps, url.Values{"client_id": {"device-client"}})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			body := decodeSuccess(t, rec)
			if want := tc.base + tc.sep + "user_code=" + body.UserCode; body.VerificationURIComplete != want {
				t.Errorf("verification_uri_complete = %s, want %s", body.VerificationURIComplete, want)
			}
		})
	}
}
