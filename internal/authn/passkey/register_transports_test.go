package passkey_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/passkey"
	"github.com/libraz/go-oidc-provider/internal/testutil/softkey"
)

// TestFinishRegistration_Transports pins which transport hints of the browser's
// answer are stored; the registration succeeds whatever they hold.
func TestFinishRegistration_Transports(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		sent string
		want []string
	}{
		"known":              {`["internal","hybrid"]`, []string{"internal", "hybrid"}},
		"unknown name":       {`["smart-card2","usb"]`, []string{"smart-card2", "usb"}},
		"longest":            {`["` + strings.Repeat("a", 32) + `"]`, []string{strings.Repeat("a", 32)}},
		"too long":           {`["` + strings.Repeat("a", 33) + `","usb"]`, []string{"usb"}},
		"unpaired surrogate": {`["internal","a\ud800"]`, []string{"internal"}},
		"not UTF-8":          {"[\"internal\",\"a\xff\"]", []string{"internal"}},
		"upper case":         {`["USB","nfc"]`, []string{"nfc"}},
		"control character":  {`["usb\n","nfc"]`, []string{"nfc"}},
		"empty name":         {`["","nfc"]`, []string{"nfc"}},
		"none left":          {`["USB"]`, nil},
		"none sent":          {`[]`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := newTestVerifier(t, time.Now())
			got := registerWithTransports(t, v, tc.sent)
			if !slices.Equal(got.Transports, tc.want) {
				t.Errorf("transports = %+q, want %+q", got.Transports, tc.want)
			}
			if none := registerWithTransports(t, v, `[]`); len(tc.want) == 0 && (got.Transports == nil) != (none.Transports == nil) {
				t.Errorf("stored as %#v, want as without transports: %#v", got.Transports, none.Transports)
			}
		})
	}
}

func registerWithTransports(t *testing.T, v *passkey.Verifier, transports string) *passkey.Credential {
	t.Helper()
	ctx := context.Background()

	key, err := softkey.New()
	if err != nil {
		t.Fatalf("softkey.New: %v", err)
	}
	opts, session, err := v.BeginRegistration(ctx, roundTripSubject, roundTripName, "Alice", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	challenge, err := softkey.ChallengeFromOptions(opts.PublicKey)
	if err != nil {
		t.Fatalf("ChallengeFromOptions: %v", err)
	}
	response, err := key.Create(roundTripRPID, roundTripOrigin, challenge)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	const sent = `"transports":["internal"]`
	if !bytes.Contains(response, []byte(sent)) {
		t.Fatalf("%s not in the response", sent)
	}
	response = bytes.Replace(response, []byte(sent), []byte(`"transports":`+transports), 1)
	cred, err := v.FinishRegistration(ctx, newEmptyPasskeyStore(t), session, roundTripSubject, roundTripName, "Alice", nil, response)
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	return cred
}
