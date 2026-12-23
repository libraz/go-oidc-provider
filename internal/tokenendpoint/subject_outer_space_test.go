package tokenendpoint_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/store"
)

// TestPolledGrants_UnusableSubject approves through the store, as an
// embedder does, naming a subject the OP takes from nobody. The redemption
// is refused like one that names nobody, and spends nothing.
func TestPolledGrants_UnusableSubject(t *testing.T) {
	t.Parallel()

	refused := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if body := decodeRecorderJSON(t, rec); rec.Code != http.StatusBadRequest || body["error"] != "invalid_grant" {
			t.Fatalf("redemption: %d %v, want 400 invalid_grant", rec.Code, body)
		}
		assertNoCredentialsIssued(t, rec.Body.Bytes())
	}
	for name, subject := range map[string]string{"outer space": "user-1 ", "NUL": "user\x00-1", "invalid UTF-8": "user\xff-1"} {
		t.Run("CIBA, "+name, func(t *testing.T) {
			t.Parallel()
			f := newCIBAFixture(t)
			seedSubject(t, f.store, subject)
			f.seedCIBARequest(t, &store.CIBARequest{ID: "ciba-pad", Scope: []string{"openid"}})
			if err := f.store.CIBARequests().Approve(context.Background(), "ciba-pad", subject, "", f.clock.now); err != nil {
				t.Fatalf("Approve: %v", err)
			}
			refused(t, f.post(t, url.Values{"grant_type": {"urn:openid:params:grant-type:ciba"}, "auth_req_id": {"ciba-pad"}}))
			rec, err := f.store.CIBARequests().FindByAuthReqID(context.Background(), "ciba-pad")
			if err != nil || rec.Status == store.CIBARequestStatusConsumed {
				t.Errorf("record = %+v, %v, want one not consumed", rec, err)
			}
		})
		t.Run("device code, "+name, func(t *testing.T) {
			t.Parallel()
			f := newDeviceCodeFixture(t)
			seedSubject(t, f.store, subject)
			f.seedDeviceCode(t, &store.DeviceCode{ID: "dc-pad", UserCode: "PADD-PADD", Scope: []string{"openid"}})
			if err := f.store.DeviceCodes().Approve(context.Background(), "dc-pad", subject, f.clock.now); err != nil {
				t.Fatalf("Approve: %v", err)
			}
			refused(t, f.post(t, url.Values{"grant_type": {devCodeGrantURN}, "device_code": {"dc-pad"}}))
		})
	}
}

// TestCustomGrant_UnusableSubject pins the wire answer to a handler that
// returns such a subject: the handler's defect, not the client's grant.
func TestCustomGrant_UnusableSubject(t *testing.T) {
	t.Parallel()

	const grantURN = "urn:example:grant-type:padded-subject"
	f, _ := customGrantAuditFixture(t, &recordingGrant{name: grantURN, response: op.CustomGrantResponse{
		BoundAccessToken: &op.BoundAccessToken{}, Subject: "user-1 ", Scope: []string{"read"},
	}})
	client, secret := customGrantRefreshClient(t, f.prov, "client-cg-pad", grantURN, []string{"read"}, nil)
	resp := f.post(t, url.Values{"grant_type": {grantURN}}, client.ID, secret)
	defer func() { _ = resp.Body.Close() }()
	if body := decodeJSON(t, resp); resp.StatusCode != http.StatusInternalServerError || body["error"] != "server_error" {
		t.Errorf("response: %d %v, want 500 server_error", resp.StatusCode, body)
	}
}
