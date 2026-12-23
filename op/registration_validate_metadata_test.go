package op_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestIntegration_DCR_ValidateMetadataSeesUserInfoSignedResponseAlg hands the
// requested UserInfo signing algorithm to the embedder's policy at
// registration and at update.
func TestIntegration_DCR_ValidateMetadataSeesUserInfoSignedResponseAlg(t *testing.T) {
	t.Parallel()

	seen := make(chan string, 1)
	clock := dcrFixedClock()
	provider, err := op.New(append(dcrBaseOpts(t, inmem.New(inmem.WithClock(clock)), clock),
		op.WithDynamicRegistration(op.DynamicRegistration{
			ValidateMetadata: func(_ context.Context, m op.ClientMetadata) error {
				seen <- m.UserInfoSignedResponseAlg
				return nil
			},
		}))...)
	if err != nil {
		t.Fatalf("op.New: %v", err)
	}
	srv := httptest.NewServer(provider)
	t.Cleanup(srv.Close)
	issued, err := provider.IssueInitialAccessToken(context.Background(), op.InitialAccessTokenSpec{})
	if err != nil {
		t.Fatalf("IssueInitialAccessToken: %v", err)
	}

	payload := map[string]any{
		"redirect_uris":                []string{"https://rp.test.invalid/callback"},
		"userinfo_signed_response_alg": "ES256",
	}
	created := postJSON(t, srv.URL+"/oidc/register", issued.Value, payload)
	if created.status != http.StatusCreated {
		t.Fatalf("POST /register: status=%d body=%s", created.status, created.raw)
	}
	if got := <-seen; got != "ES256" {
		t.Errorf("hook at registration saw %q, want ES256", got)
	}

	clientID, _ := created.body["client_id"].(string)
	rat, _ := created.body["registration_access_token"].(string)
	for _, tc := range []struct{ sent, want string }{{"ES256", "ES256"}, {"none", ""}} {
		payload["client_id"], payload["userinfo_signed_response_alg"] = clientID, tc.sent
		updated := requestJSON(t, http.MethodPut, srv.URL+"/oidc/register/"+clientID, rat, payload)
		if updated.status != http.StatusOK {
			t.Fatalf("PUT with %q: status=%d body=%s", tc.sent, updated.status, updated.raw)
		}
		if got := <-seen; got != tc.want {
			t.Errorf("hook at update with %q saw %q, want %q", tc.sent, got, tc.want)
		}
		rat, _ = updated.body["registration_access_token"].(string)
	}
}
