package op_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestIntegration_DCR_RequireSignedRequestObject requires registration to
// accept require_signed_request_object true exactly where the OP enforces
// it: under FAPI 2.0 Message Signing, and not under the default profile.
func TestIntegration_DCR_RequireSignedRequestObject(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		opts       []op.Option
		wantStatus int
	}{
		"message signing enforces it": {[]op.Option{
			op.WithProfile(profile.FAPI2MessageSigning),
			op.WithDPoPNonceSource(stubDPoPNonceSource{}),
		}, http.StatusCreated},
		"default profile does not": {[]op.Option{op.WithFeature(feature.JAR)}, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := dcrFixedClock()
			opts := append(dcrBaseOpts(t, inmem.New(inmem.WithClock(clock)), clock),
				op.WithDynamicRegistration(op.DynamicRegistration{}))
			provider, err := op.New(append(opts, tc.opts...)...)
			if err != nil {
				t.Fatalf("op.New: %v", err)
			}
			srv := httptest.NewServer(provider)
			t.Cleanup(srv.Close)
			issued, err := provider.IssueInitialAccessToken(context.Background(), op.InitialAccessTokenSpec{})
			if err != nil {
				t.Fatalf("IssueInitialAccessToken: %v", err)
			}
			created := postJSON(t, srv.URL+"/oidc/register", issued.Value, map[string]any{ //nolint:gosec // G101 false positive: "private_key_jwt" is the OIDC auth-method name, not a credential.
				"redirect_uris":                 []string{"https://rp.test.invalid/callback"},
				"jwks_uri":                      "https://rp.test.invalid/jwks.json",
				"token_endpoint_auth_method":    "private_key_jwt",
				"require_signed_request_object": true,
			})
			if created.status != tc.wantStatus {
				t.Fatalf("POST /register: status=%d want %d body=%s", created.status, tc.wantStatus, created.raw)
			}
			if tc.wantStatus != http.StatusCreated && created.body["error"] != "invalid_client_metadata" {
				t.Errorf("error = %v, want invalid_client_metadata", created.body["error"])
			}
		})
	}
}
