package devicecodekit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// foldingCodes answers every lookup by user_code with one record, as a store
// does that takes two codes for the same.
type foldingCodes struct {
	store.DeviceCodeStore

	rec *store.DeviceCode
}

func (s foldingCodes) FindByUserCode(context.Context, string) (*store.DeviceCode, error) {
	return s.rec, nil
}

// TestRecordOfAnotherUserCodeIsUnknown: its client and scopes must not be shown
// for the code the user typed, nor its state decide about that code.
func TestRecordOfAnotherUserCodeIsUnknown(t *testing.T) {
	t.Parallel()
	const typed, other = "ABCDEFGH", "ZZZZZZZZ"
	ds := inmem.New().DeviceCodes()
	makePendingRecord(t, ds, "dc-1", typed)
	makePendingRecord(t, ds, "dc-2", other)
	rec, err := ds.FindByUserCode(t.Context(), other)
	if err != nil {
		t.Fatalf("FindByUserCode: %v", err)
	}
	deps := &devicecodekit.Deps{DeviceCodes: foldingCodes{ds, rec}}

	for name, call := range map[string]func() error{
		"PendingRequest": func() error {
			_, err := devicecodekit.PendingRequest(t.Context(), deps, typed)
			return err
		},
		"VerifyUserCodeByUserCode": func() error {
			_, err := devicecodekit.VerifyUserCodeByUserCode(t.Context(), deps, typed, typed)
			return err
		},
		"ApproveUserCode": func() error {
			return devicecodekit.ApproveUserCode(t.Context(), deps, typed, "alice", time.Time{})
		},
		"DenyUserCode": func() error {
			return devicecodekit.DenyUserCode(t.Context(), deps, typed, devicecodekit.DenyReasonUserDenied)
		},
	} {
		if err := call(); !errors.Is(err, devicecodekit.ErrUnknownDeviceCode) {
			t.Errorf("%s = %v, want ErrUnknownDeviceCode", name, err)
		}
	}
	for _, code := range []string{typed, other} {
		if got, err := ds.FindByUserCode(t.Context(), code); err != nil || got.Status != store.DeviceCodeStatusPending || got.UserCodeStrikes != 0 {
			t.Errorf("record of %s = %+v, %v, want it untouched", code, got, err)
		}
	}
}
