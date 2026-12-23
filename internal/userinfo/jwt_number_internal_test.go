//nolint:testpackage // reaches the unexported signer.
package userinfo

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/keys"
)

// TestSignUserInfoJWT_KeepsNumbers: a claim a user store returns as a
// [json.Number] stays a number inside the signed response.
func TestSignUserInfoJWT_KeepsNumbers(t *testing.T) {
	t.Parallel()
	entry, err := keys.GenerateES256("k1")
	if err != nil {
		t.Fatalf("GenerateES256: %v", err)
	}
	set, err := keys.NewSet([]keys.Entry{entry})
	if err != nil {
		t.Fatalf("NewSet: %v", err)
	}
	raw, err := signUserInfoJWT(set, map[string]any{"sub": "alice", "employee_no": json.Number("9007199254740993")})
	if err != nil {
		t.Fatalf("signUserInfoJWT: %v", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(raw, ".")[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if !strings.Contains(string(payload), `"employee_no":9007199254740993`) {
		t.Errorf("payload = %s, want employee_no as a number", payload)
	}
}
