package devicecodekit_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestApproveUserCodeWithAuthContext walks every combination of store
// support, acr, amr and AuthTime. A refused approval must leave the record
// pending; an accepted one must record exactly what was asserted.
func TestApproveUserCodeWithAuthContext(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	authTimes := []struct {
		name    string
		at      time.Time
		refused bool
	}{
		{"not asserted", time.Time{}, false},
		{"past", now.Add(-time.Hour), false},
		{"ahead within leeway", now.Add(30 * time.Second), false},
		{"ahead beyond leeway", now.Add(31 * time.Second), true},
	}
	for _, extended := range []bool{true, false} {
		for _, acr := range []string{"", "urn:acr:mfa"} {
			for _, amr := range [][]string{nil, {"pwd", "otp"}} {
				for _, at := range authTimes {
					t.Run(fmt.Sprintf("extended=%t/acr=%s/amr=%v/%s", extended, acr, amr, at.name), func(t *testing.T) {
						t.Parallel()
						ds := inmem.New().DeviceCodes()
						makePendingRecord(t, ds, "dc", "ABCDEFGH")
						deps := &devicecodekit.Deps{DeviceCodes: ds, Clock: fixedClock{now: now}}
						if !extended {
							// Embedding the interface hides the extension.
							deps.DeviceCodes = struct{ store.DeviceCodeStore }{ds}
						}
						var want error
						switch {
						case at.refused:
							want = devicecodekit.ErrInvalidArgument
						case !extended && (acr != "" || len(amr) > 0):
							want = devicecodekit.ErrAuthContextUnsupported
						}

						err := devicecodekit.ApproveUserCodeWithAuthContext(t.Context(), deps, "abcd-efgh", "user-1",
							devicecodekit.AuthContext{ACR: acr, AMR: amr, AuthTime: at.at})
						if !errors.Is(err, want) {
							t.Fatalf("err=%v want %v", err, want)
						}
						rec, err := ds.FindByDeviceCode(t.Context(), "dc")
						if err != nil {
							t.Fatalf("FindByDeviceCode: %v", err)
						}
						if want != nil {
							if rec.Status != store.DeviceCodeStatusPending {
								t.Fatalf("status=%v after a refused approval, want pending", rec.Status)
							}
							return
						}
						if rec.Status != store.DeviceCodeStatusApproved || rec.Subject != "user-1" || rec.ACR != acr ||
							!slices.Equal(rec.AMR, amr) || !rec.AuthTime.Equal(at.at) {
							t.Fatalf("record=%+v, want exactly the asserted context", rec)
						}
					})
				}
			}
		}
	}
}

// TestApproveUserCode_RefusesAFutureAuthTime pins the plain helper to the
// same AuthTime rule as the context-carrying one.
func TestApproveUserCode_RefusesAFutureAuthTime(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	ds := inmem.New().DeviceCodes()
	makePendingRecord(t, ds, "dc", "ABCDEFGH")
	deps := &devicecodekit.Deps{DeviceCodes: ds, Clock: fixedClock{now: now}}
	if err := devicecodekit.ApproveUserCode(t.Context(), deps, "ABCDEFGH", "user-1", now.Add(time.Hour)); !errors.Is(err, devicecodekit.ErrInvalidArgument) {
		t.Fatalf("err=%v want ErrInvalidArgument", err)
	}
}

// An acr or amr no store can hold is refused before the approval is written.
func TestApproveUserCodeWithAuthContext_UnstorableContext(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		auth    devicecodekit.AuthContext
		refused bool
	}{
		"longest acr":       {devicecodekit.AuthContext{ACR: strings.Repeat("a", 255)}, false},
		"acr too long":      {devicecodekit.AuthContext{ACR: strings.Repeat("a", 256)}, true},
		"acr with a NUL":    {devicecodekit.AuthContext{ACR: "urn:\x00acr"}, true},
		"amr invalid UTF-8": {devicecodekit.AuthContext{AMR: []string{"pwd", "\xff"}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ds := inmem.New().DeviceCodes()
			makePendingRecord(t, ds, "dc", "ABCDEFGH")
			err := devicecodekit.ApproveUserCodeWithAuthContext(t.Context(), &devicecodekit.Deps{DeviceCodes: ds}, "ABCDEFGH", "user-1", tc.auth)
			if errors.Is(err, devicecodekit.ErrInvalidArgument) != tc.refused || (err != nil) != tc.refused {
				t.Fatalf("err = %v, want refused = %v", err, tc.refused)
			}
			rec, err := ds.FindByDeviceCode(t.Context(), "dc")
			if err != nil {
				t.Fatalf("FindByDeviceCode: %v", err)
			}
			if pending := rec.Status == store.DeviceCodeStatusPending; pending != tc.refused {
				t.Errorf("status = %v after refused = %v", rec.Status, tc.refused)
			}
		})
	}
}
