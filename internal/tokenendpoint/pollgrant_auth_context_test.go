package tokenendpoint_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestPollingGrants_CarryTheApprovedAuthentication pins that the device and
// CIBA grants stamp the approval's acr, amr and auth_time identically: on the
// id_token and access token, on the refreshed pair, and on the grant record.
// A plain approval leaves acr and amr out.
func TestPollingGrants_CarryTheApprovedAuthentication(t *testing.T) {
	t.Parallel()
	const (
		subject = "user-auth-ctx"
		acr     = "urn:acr:mfa"
	)
	type flow struct {
		store *inmem.Store
		now   time.Time
		post  func(*testing.T, url.Values) *httptest.ResponseRecorder
		form  url.Values
	}
	flows := map[string]func(t *testing.T, plain bool) flow{
		"device": func(t *testing.T, plain bool) flow {
			f := newDeviceCodeFixture(t)
			f.seedDeviceCode(t, &store.DeviceCode{ID: "dc-ctx", UserCode: "ABCDEFGH", Scope: []string{"openid"}})
			ds := f.store.DeviceCodes()
			var err error
			if plain {
				err = ds.Approve(t.Context(), "dc-ctx", subject, f.clock.now)
			} else {
				err = ds.(store.DeviceCodeStoreAuthContext).ApproveWithAuthContext(
					t.Context(), "dc-ctx", subject, acr, []string{"pwd", "otp"}, f.clock.now,
				)
			}
			if err != nil {
				t.Fatalf("approve: %v", err)
			}
			return flow{f.store, f.clock.now, f.post, url.Values{"grant_type": {devCodeGrantURN}, "device_code": {"dc-ctx"}}}
		},
		"ciba": func(t *testing.T, plain bool) flow {
			f := newCIBAFixture(t)
			f.seedCIBARequest(t, &store.CIBARequest{ID: "ar-ctx", Scope: []string{"openid"}})
			cs := f.store.CIBARequests()
			var err error
			if plain {
				err = cs.Approve(t.Context(), "ar-ctx", subject, "", f.clock.now)
			} else {
				err = cs.(store.CIBARequestStoreAuthContext).ApproveWithAuthContext(
					t.Context(), "ar-ctx", subject, acr, []string{"pwd", "otp"}, f.clock.now,
				)
			}
			if err != nil {
				t.Fatalf("approve: %v", err)
			}
			return flow{f.store, f.clock.now, f.post, url.Values{"grant_type": {"urn:openid:params:grant-type:ciba"}, "auth_req_id": {"ar-ctx"}}}
		},
	}
	for name, start := range flows {
		for _, plain := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "/with context", true: "/plain approval"}[plain], func(t *testing.T) {
				t.Parallel()
				f := start(t, plain)
				seedSubject(t, f.store, subject)
				var wantACR, wantAMR any
				var wantGrantAMR []string
				if !plain {
					wantACR, wantAMR = acr, []any{"pwd", "otp"}
					wantGrantAMR = []string{"pwd", "otp"}
				}
				redeem := func(stage string, form url.Values) map[string]any {
					rec := f.post(t, form)
					var body map[string]any
					if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK {
						t.Fatalf("%s: status=%d err=%v body=%s", stage, rec.Code, err, rec.Body)
					}
					for _, tok := range []string{"id_token", "access_token"} {
						claims := decodeJWTPayload(t, body[tok].(string))
						if claims["acr"] != wantACR || !reflect.DeepEqual(claims["amr"], wantAMR) ||
							claims["auth_time"] != float64(f.now.Unix()) {
							t.Errorf("%s %s: acr=%v amr=%v auth_time=%v, want %v %v %d",
								stage, tok, claims["acr"], claims["amr"], claims["auth_time"], wantACR, wantAMR, f.now.Unix())
						}
					}
					return body
				}
				body := redeem("redemption", f.form)
				grants, err := f.store.Grants().ListBySubject(t.Context(), subject)
				if err != nil || len(grants) != 1 {
					t.Fatalf("ListBySubject: %d grants, err=%v", len(grants), err)
				}
				if len(grants[0].AMR) != len(wantGrantAMR) || (len(wantGrantAMR) > 0 && !reflect.DeepEqual(grants[0].AMR, wantGrantAMR)) {
					t.Errorf("grant amr=%v want %v", grants[0].AMR, wantGrantAMR)
				}
				redeem("refresh", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {body["refresh_token"].(string)}})
			})
		}
	}
}
