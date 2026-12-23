package tokenendpoint_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// TestPolledGrant_ZeroExpiryIsExpired pins that an approved device_code or
// auth_req_id whose record states no expiry is refused rather than honoured
// for ever. The OP always writes one, so such a record was not its own.
func TestPolledGrant_ZeroExpiryIsExpired(t *testing.T) {
	t.Parallel()
	const subject = "user-zero-expiry"
	assertExpired := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if got := deviceCodeDecodeError(t, rec.Body.Bytes()); rec.Code != http.StatusBadRequest || got != "expired_token" {
			t.Errorf("status=%d error=%q body=%s, want 400 expired_token", rec.Code, got, rec.Body.String())
		}
	}
	t.Run("device_code", func(t *testing.T) {
		t.Parallel()
		f := newDeviceCodeFixture(t)
		seedSubject(t, f.store, subject)
		const deviceCode = "device-code-zero-expiry"
		if err := f.store.DeviceCodes().Save(t.Context(), &store.DeviceCode{
			ID: deviceCode, UserCode: "WXYZ-ZERO", ClientID: f.client.ID, Scope: []string{"openid"},
			Interval: 5 * time.Second, IssuedAt: f.clock.now, Status: store.DeviceCodeStatusPending,
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}
		if err := f.store.DeviceCodes().Approve(t.Context(), deviceCode, subject, time.Time{}); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		assertExpired(t, f.post(t, url.Values{"grant_type": {devCodeGrantURN}, "device_code": {deviceCode}}))
	})
	t.Run("ciba", func(t *testing.T) {
		t.Parallel()
		f := newCIBAFixture(t)
		seedSubject(t, f.store, subject)
		const authReqID = "auth-req-zero-expiry"
		if err := f.store.CIBARequests().Save(t.Context(), &store.CIBARequest{
			ID: authReqID, ClientID: f.client.ID, Scope: []string{"openid"},
			Interval: 5 * time.Second, IssuedAt: f.clock.now, Status: store.CIBARequestStatusPending,
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}
		if err := f.store.CIBARequests().Approve(t.Context(), authReqID, subject, "", time.Time{}); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		assertExpired(t, f.post(t, url.Values{"grant_type": {"urn:openid:params:grant-type:ciba"}, "auth_req_id": {authReqID}}))
	})
}
