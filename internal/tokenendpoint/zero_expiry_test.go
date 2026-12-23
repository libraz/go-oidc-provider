package tokenendpoint_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

// TestAuthorizationCode_ZeroExpiryIsExpired is the same for a code.
func TestAuthorizationCode_ZeroExpiryIsExpired(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	client, secret := f.confidentialClientFixture(t)
	for name, expiresAt := range map[string]time.Time{"no expiry": {}, "control": f.clock.now.Add(time.Minute)} {
		code := strings.ReplaceAll(name, " ", "-")
		f.seedUser(t, "user-zero-expiry")
		if err := f.prov.Store.AuthorizationCodes().Save(t.Context(), &store.AuthorizationCode{
			ID: code, ClientID: client.ID, Subject: "user-zero-expiry", RedirectURI: client.RedirectURIs[0],
			Scope: []string{"openid"}, CodeChallenge: zeroExpiryChallenge, CodeChallengeMethod: "S256",
			CreatedAt: f.clock.now, ExpiresAt: expiresAt,
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}
		resp := f.post(t, url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {client.RedirectURIs[0]},
			"code_verifier": {zeroExpiryVerifier},
		}, client.ID, secret)
		body := decodeJSON(t, resp)
		_ = resp.Body.Close()
		if expiresAt.IsZero() && (resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_grant") {
			t.Errorf("no expiry: %d %v, want 400 invalid_grant", resp.StatusCode, body)
		}
		if !expiresAt.IsZero() && resp.StatusCode != http.StatusOK {
			t.Errorf("control: %d %v, want 200", resp.StatusCode, body)
		}
	}
}

// The example pair of RFC 7636 appendix B.
const (
	zeroExpiryVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	zeroExpiryChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)
