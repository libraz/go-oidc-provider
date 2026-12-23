package passkey_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn/passkey"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestCeremonyOptions_ParentDomainRPID pins that enrolment and login tell the
// browser the same RP ID and verification requirement. A page on a subdomain
// that is not told the RP ID looks for credentials under its own host and
// finds none of those enrolled under the parent domain.
func TestCeremonyOptions_ParentDomainRPID(t *testing.T) {
	t.Parallel()

	const rpID = "example.com"
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		requireUV bool
		subject   string
		wantUV    string
	}{
		{"known subject", false, adapterTestSubject, "preferred"},
		{"known subject, UV required", true, adapterTestSubject, "required"},
		{"discoverable", false, "", "required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := passkey.ConfigFrom(passkey.StepPolicy{
				RPID:                    rpID,
				RPDisplayName:           "Example Identity",
				RPOrigins:               []string{"https://id.example.com"},
				SessionTTL:              5 * time.Minute,
				RequireUserVerification: tc.requireUV,
			})
			cfg.AllowDiscoverable = tc.subject == ""
			v, err := passkey.New(cfg)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			v.Clock = timex.ClockFunc(func() time.Time { return now })

			ch, _, err := v.BeginRegistration(context.Background(), adapterTestSubject, "alice", "Alice", nil)
			if err != nil {
				t.Fatalf("BeginRegistration: %v", err)
			}
			var creation struct {
				RP struct {
					ID string `json:"id"`
				} `json:"rp"`
				AuthenticatorSelection struct {
					UserVerification string `json:"userVerification"`
				} `json:"authenticatorSelection"`
			}
			if err := json.Unmarshal(ch.PublicKey, &creation); err != nil {
				t.Fatalf("decode creation options: %v", err)
			}
			if creation.RP.ID != rpID {
				t.Errorf("enrolment rp.id = %q, want %q", creation.RP.ID, rpID)
			}
			if creation.AuthenticatorSelection.UserVerification == "" {
				t.Error("enrolment states no userVerification")
			}

			st := inmem.New().Passkeys()
			if err := st.Put(context.Background(), &store.PasskeyRecord{
				CredentialID: []byte{1}, Subject: adapterTestSubject, PublicKey: []byte{2}, AAGUID: make([]byte, 16),
			}); err != nil {
				t.Fatalf("seed: %v", err)
			}
			adapter, err := passkey.NewAuthenticator(v, st)
			if err != nil {
				t.Fatalf("NewAuthenticator: %v", err)
			}
			step, err := adapter.Begin(context.Background(), op.BeginInput{Subject: tc.subject, AuthTime: now})
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			data, ok := step.Prompt.Data.(interaction.PasskeyPromptData)
			if !ok {
				t.Fatalf("Prompt.Data = %T", step.Prompt.Data)
			}
			if data.RPID != rpID || data.UserVerification != tc.wantUV {
				t.Errorf("login rp_id=%q user_verification=%q, want %q and %q",
					data.RPID, data.UserVerification, rpID, tc.wantUV)
			}
		})
	}
}
