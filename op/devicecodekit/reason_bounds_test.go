package devicecodekit_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/store"
)

// A reason the grant tombstone cannot hold is refused before the record
// changes: refused later, the device code would be denied while the JWT access
// tokens of the grant stay live.
func TestReasonThatNoStoreHoldsIsRefusedBeforeAnyWrite(t *testing.T) {
	t.Parallel()
	calls := map[string]func(context.Context, *devicecodekit.Deps, string) error{
		"Revoke": func(ctx context.Context, d *devicecodekit.Deps, reason string) error {
			return devicecodekit.Revoke(ctx, d, "dc-reason", reason)
		},
		"DenyUserCode": func(ctx context.Context, d *devicecodekit.Deps, reason string) error {
			return devicecodekit.DenyUserCode(ctx, d, "BCDF-GHJK", reason)
		},
	}
	reasons := map[string]struct {
		reason  string
		refused bool
	}{
		"longest":                {strings.Repeat("r", 64), false},
		"longest, in multi-byte": {strings.Repeat("理", 64), false},
		"one too long":           {strings.Repeat("r", 65), true},
		"NUL":                    {"lost\x00device", true},
		"invalid UTF-8":          {"lost\xffdevice", true},
	}
	for call, do := range calls {
		for name, tc := range reasons {
			t.Run(call+"/"+name, func(t *testing.T) {
				t.Parallel()
				s := newVerificationStore()
				codes := newPendingDeviceCode(t, s, "dc-reason", "BCDFGHJK")
				err := do(t.Context(), &devicecodekit.Deps{
					DeviceCodes:        codes,
					RevocationStrategy: store.RevocationStrategyNone,
					Clock:              fixedClock{now: verificationNow},
				}, tc.reason)
				rec, findErr := codes.FindByDeviceCode(t.Context(), "dc-reason")
				if findErr != nil {
					t.Fatalf("FindByDeviceCode: %v", findErr)
				}
				if !tc.refused {
					if err != nil || rec.Status != store.DeviceCodeStatusDenied || rec.DenyReason != tc.reason {
						t.Fatalf("err=%v status=%s reason=%q, want the denial recorded", err, rec.Status, rec.DenyReason)
					}
					return
				}
				if !errors.Is(err, devicecodekit.ErrInvalidArgument) {
					t.Fatalf("err = %v, want ErrInvalidArgument", err)
				}
				if rec.Status != store.DeviceCodeStatusPending {
					t.Fatalf("status = %s after a refused call, want pending", rec.Status)
				}
			})
		}
	}
}
