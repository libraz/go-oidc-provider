package devicecodekit_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestPendingRequest pins that a page can read the record behind a code as
// the user typed it, and that the record never carries the device_code.
func TestPendingRequest(t *testing.T) {
	t.Parallel()

	ds := inmem.New().DeviceCodes()
	makePendingRecord(t, ds, "dc-1", "ABCDEFGH")
	makePendingRecord(t, ds, "dc-2", "01100110")
	makePendingRecord(t, ds, "dc-3", "ZZZZZZZZ")
	deps := &devicecodekit.Deps{DeviceCodes: ds}
	if err := devicecodekit.DenyUserCode(t.Context(), deps, "ZZZZZZZZ", devicecodekit.DenyReasonUserDenied); err != nil {
		t.Fatalf("DenyUserCode: %v", err)
	}

	for _, tc := range []struct {
		typed, want string
		err         error
	}{
		{typed: "ABCDEFGH", want: "ABCDEFGH"},
		{typed: "abcd-efgh", want: "ABCDEFGH"},
		{typed: " ab cd_ef gh", want: "ABCDEFGH"},
		{typed: "oil0-Oli0", want: "01100110"},
		{typed: "ABCD-EFGJ", err: devicecodekit.ErrUnknownDeviceCode},
		{typed: "ABCD", err: devicecodekit.ErrUnknownDeviceCode},
		{typed: "", err: devicecodekit.ErrUnknownDeviceCode},
		{typed: "zzzz-zzzz", err: devicecodekit.ErrAlreadyDecided},
	} {
		rec, err := devicecodekit.PendingRequest(t.Context(), deps, tc.typed)
		if !errors.Is(err, tc.err) {
			t.Errorf("PendingRequest(%q) err = %v, want %v", tc.typed, err, tc.err)
			continue
		}
		if tc.err != nil {
			if rec != nil {
				t.Errorf("PendingRequest(%q) returned a record with its error", tc.typed)
			}
			continue
		}
		want, err := ds.FindByUserCode(t.Context(), tc.want)
		if err != nil {
			t.Fatalf("FindByUserCode(%q): %v", tc.want, err)
		}
		if rec.UserCode != tc.want || rec.ID != "" || rec.ClientID != want.ClientID || !slices.Equal(rec.Scope, want.Scope) {
			t.Errorf("PendingRequest(%q) = %+v, want the record of %s without its device_code", tc.typed, rec, tc.want)
		}
	}
	for _, bad := range []*devicecodekit.Deps{nil, {}, {DeviceCodes: store.DeviceCodeStore(nil)}} {
		if _, err := devicecodekit.PendingRequest(t.Context(), bad, "ABCDEFGH"); !errors.Is(err, devicecodekit.ErrInvalidArgument) {
			t.Errorf("err = %v without a store, want ErrInvalidArgument", err)
		}
	}
}
