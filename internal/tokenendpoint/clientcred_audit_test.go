package tokenendpoint_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/op"
)

// TestClientCredentials_OutcomeIsAudited pins one outcome event per
// request from an authenticated client, with the failed check named.
func TestClientCredentials_OutcomeIsAudited(t *testing.T) {
	t.Parallel()

	const allowed = "https://api.example.com"
	cases := []struct {
		name       string
		form       url.Values
		wantStatus int
		wantReason string
	}{
		{"granted", url.Values{"scope": {"read"}, "resource": {allowed}}, http.StatusOK, ""},
		{"unregistered scope", url.Values{"scope": {"admin"}}, http.StatusBadRequest, "scope"},
		{"openid scope", url.Values{"scope": {"openid"}}, http.StatusBadRequest, "scope"},
		{"unregistered resource", url.Values{"resource": {"https://other.example.com"}}, http.StatusBadRequest, "resource"},
		{"malformed resource", url.Values{"resource": {"not-absolute"}}, http.StatusBadRequest, "resource"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			capture := newAuditCapture()
			f := newClientCredsFixture(t, op.WithAuditLogger(capture.logger()))
			client, secret := clientCredsClientWithResources(t, f.prov, "client-cc-audit", []string{"read"}, []string{allowed})

			tc.form.Set("grant_type", "client_credentials")
			resp := f.post(t, tc.form, client.ID, secret)
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%v", resp.StatusCode, tc.wantStatus, decodeJSON(t, resp))
			}

			granted := capture.findEvent(t, string(auditevent.AuditClientCredentialsGranted))
			rejected := capture.findEvent(t, string(auditevent.AuditClientCredentialsRejected))
			if (granted != nil) != (tc.wantReason == "") || (rejected != nil) != (tc.wantReason != "") {
				t.Fatalf("granted = %v, rejected = %v; want only the actual outcome", granted, rejected)
			}
			outcome := granted
			if rejected != nil {
				outcome = rejected
				extras, _ := rejected["extras"].(map[string]any)
				if extras["reason"] != tc.wantReason {
					t.Errorf("extras = %v, want reason %q", extras, tc.wantReason)
				}
			}
			if outcome["client_id"] != client.ID {
				t.Errorf("client_id = %v, want %q", outcome["client_id"], client.ID)
			}
		})
	}
}
