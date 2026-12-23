package tokenendpoint_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestCustomGrant_InvalidClientCarriesBasicChallenge pins RFC 6749 §5.2
// on the custom-grant path: an invalid_client the handler returns answers
// a Basic-authenticated request with the same challenge the endpoint's
// own authentication failure carries, and any other code with none.
func TestCustomGrant_InvalidClientCarriesBasicChallenge(t *testing.T) {
	t.Parallel()
	const grantURN = "urn:example:grant-type:invalid-client"
	for _, tc := range []struct {
		code       string
		wantStatus int
		wantHeader bool
	}{
		{code: "invalid_client", wantStatus: http.StatusUnauthorized, wantHeader: true},
		{code: "invalid_grant", wantStatus: http.StatusBadRequest},
	} {
		t.Run(tc.code, func(t *testing.T) {
			t.Parallel()
			handler := &recordingGrant{name: grantURN, err: &op.Error{Code: tc.code, Description: "refused"}}
			prov := testkit.NewProvider(t, testkit.WithOptions(op.WithCustomGrant(handler)))
			f := &fixture{prov: prov, endpoint: prov.Server.URL + "/oidc/token"}
			client, secret := customGrantClient(t, prov, grantURN, []string{"read"}, nil)
			form := url.Values{"grant_type": {grantURN}}

			builtin := f.post(t, form, client.ID, "wrong-secret")
			defer builtin.Body.Close()
			challenge := builtin.Header.Get("WWW-Authenticate")
			if challenge == "" {
				t.Fatal("built-in authentication failure carries no challenge to compare against")
			}

			resp := f.post(t, form, client.ID, secret)
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%v", resp.StatusCode, tc.wantStatus, decodeJSON(t, resp))
			}
			want := ""
			if tc.wantHeader {
				want = challenge
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != want {
				t.Errorf("WWW-Authenticate = %q, want %q", got, want)
			}
		})
	}
}
