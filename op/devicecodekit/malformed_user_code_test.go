package devicecodekit_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/devicecodekit"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestDecisionHelpers_MalformedUserCodeIsUnknown pins that a code the user
// mistyped is answered like one that names no record, while an argument only
// the calling code can get wrong stays ErrInvalidArgument.
func TestDecisionHelpers_MalformedUserCodeIsUnknown(t *testing.T) {
	t.Parallel()

	helpers := map[string]func(t *testing.T, deps *devicecodekit.Deps, userCode string) error{
		"PendingRequest": func(t *testing.T, deps *devicecodekit.Deps, userCode string) error {
			t.Helper()
			_, err := devicecodekit.PendingRequest(t.Context(), deps, userCode)
			return err
		},
		"ApproveUserCode": func(t *testing.T, deps *devicecodekit.Deps, userCode string) error {
			t.Helper()
			return devicecodekit.ApproveUserCode(t.Context(), deps, userCode, "user-1", time.Time{})
		},
		"ApproveUserCodeWithAuthContext": func(t *testing.T, deps *devicecodekit.Deps, userCode string) error {
			t.Helper()
			return devicecodekit.ApproveUserCodeWithAuthContext(t.Context(), deps, userCode, "user-1",
				devicecodekit.AuthContext{ACR: "urn:acr:mfa"})
		},
		"DenyUserCode": func(t *testing.T, deps *devicecodekit.Deps, userCode string) error {
			t.Helper()
			return devicecodekit.DenyUserCode(t.Context(), deps, userCode, devicecodekit.DenyReasonUserDenied)
		},
		"VerifyUserCodeByAttemptKey": func(t *testing.T, deps *devicecodekit.Deps, userCode string) error {
			t.Helper()
			_, err := devicecodekit.VerifyUserCodeByAttemptKey(t.Context(), deps, "browser-session", userCode)
			return err
		},
	}
	for name, call := range helpers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, userCode := range []string{"", "ABCD", "ABCD-EFG!", "ABCDEFGHJ", "ZZZZ9999"} {
				capture := &captureEmitter{}
				deps := &devicecodekit.Deps{DeviceCodes: inmem.New().DeviceCodes()}
				deps.SetAuditEmitter(capture)
				if err := call(t, deps, userCode); !errors.Is(err, devicecodekit.ErrUnknownDeviceCode) {
					t.Errorf("user_code %q: err=%v want ErrUnknownDeviceCode", userCode, err)
				}
				if capture.containsName("device_code.verification.approved") || capture.containsName("device_code.verification.denied") {
					t.Errorf("user_code %q: audited as a decision: %v", userCode, capture.names())
				}
			}
			if err := call(t, &devicecodekit.Deps{}, "ABCD"); !errors.Is(err, devicecodekit.ErrInvalidArgument) {
				t.Errorf("no store: err=%v want ErrInvalidArgument", err)
			}
		})
	}

	deps := &devicecodekit.Deps{DeviceCodes: inmem.New().DeviceCodes()}
	for _, subject := range []string{"", "user-1 ", "\u00A0user-1", "user\x00-1", "user\xff-1", strings.Repeat("s", 256)} {
		if err := devicecodekit.ApproveUserCode(t.Context(), deps, "ABCD", subject, time.Time{}); !errors.Is(err, devicecodekit.ErrInvalidArgument) {
			t.Errorf("subject %q: err=%v want ErrInvalidArgument", subject, err)
		}
	}
}

// TestVerifyUserCodeByAttemptKey_MalformedCostsAsMuchAsUnknown pins that the
// attempt budget runs out after the same number of guesses whether they are
// malformed or merely unknown, so the format is not a free oracle.
func TestVerifyUserCodeByAttemptKey_MalformedCostsAsMuchAsUnknown(t *testing.T) {
	t.Parallel()
	for _, userCode := range []string{"", "ABCD", "ZZZZ9999"} {
		deps := &devicecodekit.Deps{
			DeviceCodes:    inmem.New().DeviceCodes(),
			AttemptLimiter: devicecodekit.NewAttemptLimiter(3),
		}
		for attempt := 1; attempt <= 4; attempt++ {
			want := devicecodekit.ErrUnknownDeviceCode
			if attempt == 4 {
				want = devicecodekit.ErrAttemptLocked
			}
			if _, err := devicecodekit.VerifyUserCodeByAttemptKey(t.Context(), deps, "browser-session", userCode); !errors.Is(err, want) {
				t.Errorf("user_code %q attempt %d: err=%v want %v", userCode, attempt, err, want)
			}
		}
	}
}
