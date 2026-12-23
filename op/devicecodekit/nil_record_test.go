package devicecodekit_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// nilRecordStore answers every lookup with a nil record and a nil error,
// which the store contract forbids.
type nilRecordStore struct{ store.DeviceCodeStore }

func (nilRecordStore) FindByDeviceCode(context.Context, string) (*store.DeviceCode, error) {
	return nil, nil //nolint:nilnil // the contract violation under test
}

func (nilRecordStore) FindByUserCode(context.Context, string) (*store.DeviceCode, error) {
	return nil, nil //nolint:nilnil // the contract violation under test
}

// TestNilRecordIsAnUnknownCode pins that a store breaking the lookup
// contract is answered as an unknown code by every helper that reads the
// record, as the token endpoint does.
func TestNilRecordIsAnUnknownCode(t *testing.T) {
	t.Parallel()

	st := inmem.New()
	deps := &devicecodekit.Deps{DeviceCodes: nilRecordStore{st.DeviceCodes()}, GrantRevocations: st.GrantRevocations()}
	ctx := context.Background()
	const userCode = "BCDF-GHJK"
	calls := map[string]func() error{
		"VerifyUserCode": func() error {
			_, err := devicecodekit.VerifyUserCode(ctx, deps, "device-code", userCode)
			return err
		},
		"VerifyUserCodeByUserCode": func() error {
			_, err := devicecodekit.VerifyUserCodeByUserCode(ctx, deps, userCode, userCode)
			return err
		},
		"VerifyUserCodeByAttemptKey": func() error {
			_, err := devicecodekit.VerifyUserCodeByAttemptKey(ctx, deps, "ceremony", userCode)
			return err
		},
		"PendingRequest": func() error {
			_, err := devicecodekit.PendingRequest(ctx, deps, userCode)
			return err
		},
		"Revoke": func() error {
			return devicecodekit.Revoke(ctx, deps, "device-code", devicecodekit.DenyReasonUserRevokedDevice)
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("panicked: %v", p)
				}
			}()
			if err := call(); !errors.Is(err, devicecodekit.ErrUnknownDeviceCode) {
				t.Errorf("err = %v, want ErrUnknownDeviceCode", err)
			}
		})
	}
}
