package passkey_test

import (
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/passkey"
	"github.com/libraz/go-oidc-provider/internal/authn/passkey/passkeytest"
	"github.com/libraz/go-oidc-provider/internal/timex"
	"github.com/libraz/go-oidc-provider/op/store"
)

// newRecheckFixture is [newDiscFixture] with an AAGUID allowlist that is
// re-checked at assertion time.
func newRecheckFixture(t *testing.T) *discFixture {
	t.Helper()
	f := newDiscFixture(t, true)
	v, err := passkey.New(passkey.Config{
		RPID:                     discRPID,
		RPDisplayName:            "Example Identity",
		RPOrigins:                []string{discOrigin},
		AllowDiscoverable:        true,
		AttestationPreference:    "direct",
		AAGUIDAllowlist:          []string{allowedAAGUIDStr},
		AttestationRoots:         testAttestationRoots(t),
		AAGUIDReCheckOnAssertion: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := f.now
	v.Clock = timex.ClockFunc(func() time.Time { return now })
	a, err := passkey.NewAuthenticator(v, f.store)
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	f.adapter = a
	return f
}

// TestContinue_CloneWarningIsARejectedCredential pins that a clone warning,
// raised only on a verified assertion, is terminal and counted as a failed
// attempt.
func TestContinue_CloneWarningIsARejectedCredential(t *testing.T) {
	t.Parallel()

	for name, subject := range map[string]string{"subject-bound": discSubject, "discoverable": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDiscFixture(t, true)
			key := passkeytest.New(t, discRPID)
			rec := key.Record(discSubject)
			rec.SignCount = 5
			f.seed(t, rec)

			data, scratch := f.begin(t, subject)
			resp := key.Assert(t, data.Challenge, discOrigin, []byte(discSubject), true)
			_, err := f.submit(t, subject, scratch, resp)
			if !errors.Is(err, passkey.ErrCloneDetected) || !errors.Is(err, authn.ErrFactorAbort) {
				t.Fatalf("err = %v, want ErrCloneDetected and ErrFactorAbort", err)
			}
			if !errors.Is(err, authn.ErrCredentialRejected) {
				t.Errorf("err = %v, want ErrCredentialRejected", err)
			}
		})
	}
}

// TestContinue_DisallowedAAGUIDVerdictFollowsEvaluation pins that the
// AAGUID refusal counts as a failed attempt only where the signature was
// verified before it.
func TestContinue_DisallowedAAGUIDVerdictFollowsEvaluation(t *testing.T) {
	t.Parallel()

	t.Run("after verification", func(t *testing.T) {
		t.Parallel()
		f := newRecheckFixture(t)
		key := passkeytest.New(t, discRPID)
		f.seed(t, key.Record(discSubject))

		data, scratch := f.begin(t, "")
		resp := key.Assert(t, data.Challenge, discOrigin, []byte(discSubject), true)
		_, err := f.submit(t, "", scratch, resp)
		if !errors.Is(err, passkey.ErrAAGUIDDisallowed) || !errors.Is(err, authn.ErrFactorAbort) {
			t.Fatalf("err = %v, want ErrAAGUIDDisallowed and ErrFactorAbort", err)
		}
		if !errors.Is(err, authn.ErrCredentialRejected) {
			t.Errorf("err = %v, want ErrCredentialRejected", err)
		}
	})

	t.Run("before verification", func(t *testing.T) {
		t.Parallel()
		f := newRecheckFixture(t)
		_, refused := seedMixedAAGUIDs(t, f)

		data, scratch := f.begin(t, discSubject)
		resp := refused.Assert(t, data.Challenge, discOrigin, []byte(discSubject), true)
		_, err := f.submit(t, discSubject, scratch, resp)
		if !errors.Is(err, passkey.ErrAAGUIDDisallowed) || !errors.Is(err, authn.ErrFactorAbort) {
			t.Fatalf("err = %v, want ErrAAGUIDDisallowed and ErrFactorAbort", err)
		}
		if errors.Is(err, authn.ErrCredentialRejected) {
			t.Errorf("err = %v, want no ErrCredentialRejected before the signature is checked", err)
		}
	})
}

// TestBegin_PromptOffersOnlyAssertableCredentials pins that the prompt never
// offers a credential the assertion would then refuse for its AAGUID.
func TestBegin_PromptOffersOnlyAssertableCredentials(t *testing.T) {
	t.Parallel()

	f := newRecheckFixture(t)
	allowed, _ := seedMixedAAGUIDs(t, f)

	data, _ := f.begin(t, discSubject)
	if len(data.AllowCredentials) != 1 {
		t.Fatalf("AllowCredentials len = %d, want 1", len(data.AllowCredentials))
	}
	if got, want := string(data.AllowCredentials[0].ID), string(allowed.CredentialID); got != want {
		t.Errorf("AllowCredentials[0].ID = %x, want %x", got, want)
	}
}

// seedMixedAAGUIDs registers one allowlisted and one refused credential for
// discSubject.
func seedMixedAAGUIDs(t *testing.T, f *discFixture) (store.PasskeyRecord, *passkeytest.Authenticator) {
	t.Helper()
	allowed := passkeytest.New(t, discRPID).Record(discSubject)
	allowed.AAGUID = allowedAAGUIDBytes
	refused := passkeytest.New(t, discRPID)
	f.seed(t, allowed)
	f.seed(t, refused.Record(discSubject))
	return allowed, refused
}
