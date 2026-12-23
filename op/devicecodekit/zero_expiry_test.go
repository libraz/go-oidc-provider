package devicecodekit_test

import (
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestHelpers_ExpiredRecordIsUnknown pins that the page never shows or decides
// a record the poll will refuse as expired: one past its expiry and one that
// states none are both answered as an unknown code and stay undecided.
func TestHelpers_ExpiredRecordIsUnknown(t *testing.T) {
	t.Parallel()

	const deviceCode, userCode = "dc-expired", "ABCDEFGH"
	now := time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)
	helpers := map[string]func(t *testing.T, deps *devicecodekit.Deps) error{
		"VerifyUserCode": func(t *testing.T, deps *devicecodekit.Deps) error {
			t.Helper()
			_, err := devicecodekit.VerifyUserCode(t.Context(), deps, deviceCode, userCode)
			return err
		},
		"VerifyUserCodeByUserCode": func(t *testing.T, deps *devicecodekit.Deps) error {
			t.Helper()
			_, err := devicecodekit.VerifyUserCodeByUserCode(t.Context(), deps, userCode, userCode)
			return err
		},
		"VerifyUserCodeByAttemptKey": func(t *testing.T, deps *devicecodekit.Deps) error {
			t.Helper()
			_, err := devicecodekit.VerifyUserCodeByAttemptKey(t.Context(), deps, "browser-session", userCode)
			return err
		},
		"PendingRequest": func(t *testing.T, deps *devicecodekit.Deps) error {
			t.Helper()
			_, err := devicecodekit.PendingRequest(t.Context(), deps, userCode)
			return err
		},
		"ApproveUserCode": func(t *testing.T, deps *devicecodekit.Deps) error {
			t.Helper()
			return devicecodekit.ApproveUserCode(t.Context(), deps, userCode, "user-1", time.Time{})
		},
		"ApproveUserCodeWithAuthContext": func(t *testing.T, deps *devicecodekit.Deps) error {
			t.Helper()
			return devicecodekit.ApproveUserCodeWithAuthContext(t.Context(), deps, userCode, "user-1",
				devicecodekit.AuthContext{ACR: "urn:acr:mfa"})
		},
		"DenyUserCode": func(t *testing.T, deps *devicecodekit.Deps) error {
			t.Helper()
			return devicecodekit.DenyUserCode(t.Context(), deps, userCode, devicecodekit.DenyReasonUserDenied)
		},
	}
	expiries := map[string]time.Time{"no expiry": {}, "at its expiry": now}
	for name, call := range helpers {
		for expiryName, expiresAt := range expiries {
			t.Run(name+"/"+expiryName, func(t *testing.T) {
				t.Parallel()
				// The store's clock runs behind, so its own lookup still
				// returns the record.
				ds := inmem.New(inmem.WithClock(fixedClock{now: now.Add(-time.Minute)})).DeviceCodes()
				if err := ds.Save(t.Context(), &store.DeviceCode{
					ID: deviceCode, UserCode: userCode, ClientID: "client-1", Scope: []string{"openid"},
					IssuedAt: now.Add(-time.Hour), ExpiresAt: expiresAt, Interval: 5 * time.Second,
					Status: store.DeviceCodeStatusPending,
				}); err != nil {
					t.Fatalf("Save: %v", err)
				}
				deps := &devicecodekit.Deps{DeviceCodes: ds, Clock: fixedClock{now: now}}
				if err := call(t, deps); !errors.Is(err, devicecodekit.ErrUnknownDeviceCode) {
					t.Errorf("err=%v want ErrUnknownDeviceCode", err)
				}
				rec, err := ds.FindByDeviceCode(t.Context(), deviceCode)
				if err != nil {
					t.Fatalf("FindByDeviceCode: %v", err)
				}
				if rec.Status != store.DeviceCodeStatusPending {
					t.Errorf("status=%v, want the record left pending", rec.Status)
				}
			})
		}
	}
}
