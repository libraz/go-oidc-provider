package passkey_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/passkey/passkeytest"
	"github.com/libraz/go-oidc-provider/internal/testutil/softkey"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

const discVariant = discSubject + " "

// paddedStore lists the passkeys of discVariant with those of discSubject, as
// a database that ignores trailing spaces does. With swap set it answers a
// lookup by credential ID with the record of that credential, and with subject
// set under that subject. updated is swap for UpdateAssertion alone.
type paddedStore struct {
	store.PasskeyStore
	swap    []byte
	updated []byte
	subject string
}

func (s *paddedStore) ListBySubject(ctx context.Context, subject string) ([]*store.PasskeyRecord, error) {
	recs, err := s.PasskeyStore.ListBySubject(ctx, subject)
	if err != nil || subject != discSubject {
		return recs, err
	}
	others, err := s.PasskeyStore.ListBySubject(ctx, discVariant)
	return append(recs, others...), err
}

func (s *paddedStore) Get(ctx context.Context, id []byte) (*store.PasskeyRecord, error) {
	if s.swap != nil {
		id = s.swap
	}
	return s.PasskeyStore.Get(ctx, id)
}

func (s *paddedStore) UpdateAssertion(ctx context.Context, id []byte, update store.PasskeyAssertionUpdate) (*store.PasskeyRecord, error) {
	if s.swap != nil {
		id = s.swap
	}
	if s.updated != nil {
		id = s.updated
	}
	rec, err := s.PasskeyStore.UpdateAssertion(ctx, id, update)
	if err == nil && s.subject != "" {
		rec.Subject = s.subject
	}
	return rec, err
}

// requireFault fails unless err is a store fault: no verdict on the
// credential, and not "not enrolled", which can skip the factor.
func requireFault(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s succeeded, want a store fault", what)
		return
	}
	for _, verdict := range []error{
		authn.ErrFactorRetry, authn.ErrFactorAbort, authn.ErrFactorNotEnrolled,
		authn.ErrCredentialRejected, store.ErrNotFound,
	} {
		if errors.Is(err, verdict) {
			t.Errorf("%s = %v, want a store fault rather than %v", what, err, verdict)
		}
	}
}

// TestAuthenticator_PasskeyOfAnotherSubjectIsAFault runs the factor for
// discSubject while the store lists the passkey of discVariant for it.
func TestAuthenticator_PasskeyOfAnotherSubjectIsAFault(t *testing.T) {
	t.Parallel()

	for name, enrolled := range map[string]bool{"without its own": false, "with its own": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDiscFixtureOn(t, false, &paddedStore{PasskeyStore: inmem.New().Passkeys()})
			f.seed(t, passkeytest.New(t, discRPID).Record(discVariant))
			if enrolled {
				f.seed(t, passkeytest.New(t, discRPID).Record(discSubject))
			}

			_, err := f.adapter.Enrolled(t.Context(), discSubject)
			requireFault(t, "Enrolled", err)
			_, err = f.adapter.Begin(t.Context(), authn.BeginInput{Subject: discSubject, AuthTime: f.now})
			requireFault(t, "Begin", err)
		})
	}
}

// TestAuthenticator_AssertionOfAnotherSubjectIsAFault submits the assertion of
// a passkey that is discVariant's since the prompt offered it to discSubject.
func TestAuthenticator_AssertionOfAnotherSubjectIsAFault(t *testing.T) {
	t.Parallel()

	for _, handle := range []string{"", discSubject, discVariant} {
		t.Run("handle "+handle, func(t *testing.T) {
			t.Parallel()
			f := newDiscFixtureOn(t, false, &paddedStore{PasskeyStore: inmem.New().Passkeys()})
			other := passkeytest.New(t, discRPID)
			f.seed(t, other.Record(discSubject))
			data, scratch := f.begin(t, discSubject)
			if err := f.store.Delete(t.Context(), other.Record(discSubject).CredentialID); err != nil {
				t.Fatalf("Delete: %v", err)
			}
			f.seed(t, other.Record(discVariant))

			step, err := f.submit(t, discSubject, scratch, other.Assert(t, data.Challenge, discOrigin, []byte(handle), true))
			requireFault(t, "Continue", err)
			if step.Result != nil {
				t.Errorf("signed in as %q", step.Result.Subject)
			}
		})
	}
}

// TestAuthenticator_UpdatedRecordOfAnotherIsAFault answers the reads and
// writes by credential ID with the record of another credential or subject.
func TestAuthenticator_UpdatedRecordOfAnotherIsAFault(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, subject string
		swap          bool
	}{
		{name: "discoverable, another credential", swap: true},
		{name: "discoverable, another subject"},
		{name: "bound, another credential", subject: discSubject, swap: true},
		{name: "bound, another subject", subject: discSubject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := &paddedStore{PasskeyStore: inmem.New().Passkeys()}
			f := newDiscFixtureOn(t, true, st)
			key, other := passkeytest.New(t, discRPID), passkeytest.New(t, discRPID).Record("somebody else")
			f.seed(t, key.Record(discSubject))
			f.seed(t, other)
			data, scratch := f.begin(t, tc.subject)
			if tc.swap {
				st.swap = other.CredentialID
			} else {
				st.subject = other.Subject
			}

			step, err := f.submit(t, tc.subject, scratch, key.Assert(t, data.Challenge, discOrigin, []byte(discSubject), true))
			requireFault(t, "Continue", err)
			if step.Result != nil {
				t.Errorf("signed in as %q", step.Result.Subject)
			}
		})
	}
}

// TestAuthenticator_DiscoverablePasskeyNamesItsOwner signs in without a
// subject, which takes it from the record of the credential alone.
func TestAuthenticator_DiscoverablePasskeyNamesItsOwner(t *testing.T) {
	t.Parallel()

	f := newDiscFixtureOn(t, true, &paddedStore{PasskeyStore: inmem.New().Passkeys()})
	key := passkeytest.New(t, discRPID)
	f.seed(t, key.Record(discVariant))

	data, scratch := f.begin(t, "")
	step, err := f.submit(t, "", scratch, key.Assert(t, data.Challenge, discOrigin, []byte(discSubject), true))
	requireRetry(t, step, err)
	data, scratch = f.begin(t, "")
	step, err = f.submit(t, "", scratch, key.Assert(t, data.Challenge, discOrigin, []byte(discVariant), true))
	if err != nil || step.Result == nil || step.Result.Subject != discVariant {
		t.Errorf("result = %+v, %v; want a sign-in as %q", step.Result, err, discVariant)
	}
}

// TestFinishRegistration_RecordOfAnotherCredentialIsAFault registers a key
// while the store answers for its credential ID with another credential of the
// same subject. Who holds the ID is then unknown.
func TestFinishRegistration_RecordOfAnotherCredentialIsAFault(t *testing.T) {
	t.Parallel()

	st := &paddedStore{PasskeyStore: newEmptyPasskeyStore(t)}
	v := newTestVerifier(t, time.Now())
	held, err := softkey.New()
	if err != nil {
		t.Fatalf("softkey.New: %v", err)
	}
	st.swap = enrolInto(t, v, st, held, roundTripSubject).ID
	key, err := softkey.New()
	if err != nil {
		t.Fatalf("softkey.New: %v", err)
	}

	_, err = registerAs(t, v, st, key, roundTripSubject, nil)
	requireFault(t, "FinishRegistration", err)
}

// TestAuthenticator_UpdatedRecordOfASiblingCredentialIsAFault has the store
// answer the write with another credential of the same subject, whose counter
// moved instead of that of the one used.
func TestAuthenticator_UpdatedRecordOfASiblingCredentialIsAFault(t *testing.T) {
	t.Parallel()

	for _, subject := range []string{"", discSubject} {
		t.Run("subject "+subject, func(t *testing.T) {
			t.Parallel()
			st := &paddedStore{PasskeyStore: inmem.New().Passkeys()}
			f := newDiscFixtureOn(t, true, st)
			key, sibling := passkeytest.New(t, discRPID), passkeytest.New(t, discRPID).Record(discSubject)
			f.seed(t, key.Record(discSubject))
			f.seed(t, sibling)
			st.updated = sibling.CredentialID

			data, scratch := f.begin(t, subject)
			step, err := f.submit(t, subject, scratch, key.Assert(t, data.Challenge, discOrigin, []byte(discSubject), true))
			requireFault(t, "Continue", err)
			if step.Result != nil {
				t.Errorf("signed in as %q", step.Result.Subject)
			}
		})
	}
}
