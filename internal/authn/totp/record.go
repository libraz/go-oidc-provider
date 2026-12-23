package totp

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op/store"
)

// VerifyAndRecord loads subject's record from st, checks code through v and
// persists the outcome: a compare-and-swap for a wrong code or a reset, an
// atomic Accept for a success. A lost write re-reads and re-verifies, so a
// finite set of concurrent guesses increments the counter once per request
// and a concurrent acceptance of the same code surfaces as a replay.
//
// admit, when set, is asked whether a correct code may be accepted, before
// the code is spent; its error is returned as is.
//
// The verifier's sentinel ([ErrWrongCode], [ErrReplayed], [ErrLocked],
// [ErrResetRequired], [ErrNotConfirmed]) is returned unwrapped with the
// [Result] it came with, except that an [ErrLocked] met after an earlier
// pass had judged the code wrong also wraps [authn.ErrCredentialRejected]. A
// missing record is [authn.ErrFactorNotEnrolled] and an exhausted retry
// budget is [ErrRetry]. Store faults are wrapped, and a record of another
// subject is refused before the code is checked. The cross-factor lockout is
// the caller's concern.
func VerifyAndRecord(ctx context.Context, st store.TOTPStore, v *Verifier, subject, code string, admit func() error) (*Result, error) {
	var wrong bool
	for range authn.MaxPersistRetries {
		res, verdict, retry, err := verifyOnce(ctx, st, v, subject, code, admit)
		if err != nil {
			return nil, err
		}
		if retry {
			wrong = wrong || verdict != nil
			continue
		}
		if wrong && errors.Is(verdict, ErrLocked) {
			return res, errLockEngaged
		}
		return res, verdict
	}
	return nil, ErrRetry
}

// verifyOnce is one pass of [VerifyAndRecord]: read, verify, admit, persist.
// verdict is the verifier's sentinel, err any other failure, and retry
// reports that another writer committed first.
func verifyOnce(ctx context.Context, st store.TOTPStore, v *Verifier, subject, code string, admit func() error) (res *Result, verdict error, retry bool, err error) {
	rec, err := loadRecord(ctx, st, subject)
	if err != nil {
		return nil, nil, false, err
	}
	if rec == nil {
		return nil, nil, false, authn.ErrFactorNotEnrolled
	}
	previous := cloneRecord(rec)
	res, verdict = v.Verify(ctx, rec, code)
	if verdict == nil && admit != nil {
		if err := admit(); err != nil {
			return nil, nil, false, err
		}
	}
	retry, err = persistOutcome(ctx, st, previous, res, verdict)
	return res, verdict, retry, err
}

// errSubjectMismatch reports a store that answered Get with another
// subject's record. It is a store fault, not a judgement on the code.
var errSubjectMismatch = errors.New("totp: store returned record for a different subject")

// loadRecord reads subject's record from st. It returns nil without an
// error when there is none, and fails closed on a record that belongs to
// another subject: its secret opens under its own Subject as AAD.
func loadRecord(ctx context.Context, st store.TOTPStore, subject string) (*store.TOTPRecord, error) {
	rec, err := st.Get(ctx, subject)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil //nolint:nilnil // an absent record is a valid state.
		}
		return nil, fmt.Errorf("totp: load record: %w", err)
	}
	if rec != nil && rec.Subject != subject {
		return nil, errSubjectMismatch
	}
	return rec, nil
}

// persistOutcome writes the verifier's verdict back. Locked and replayed
// leave the record unchanged and success goes through Accept; the remaining
// outcomes use CAS to keep every counter update. retry reports a lost race
// that the caller resolves by re-reading the record.
func persistOutcome(ctx context.Context, st store.TOTPStore, previous *store.TOTPRecord, res *Result, verr error) (retry bool, err error) {
	if res != nil && res.Record != nil && res.Outcome != OutcomeLocked &&
		res.Outcome != OutcomeSuccess && res.Outcome != OutcomeReplayed {
		if perr := st.CompareAndSwap(ctx, previous, res.Record); perr != nil {
			if errors.Is(perr, store.ErrAlreadyConsumed) {
				return true, nil
			}
			return false, fmt.Errorf("totp: persist record: %w", perr)
		}
	}
	if verr == nil {
		if perr := st.Accept(ctx, res.Record); perr != nil {
			if errors.Is(perr, store.ErrAlreadyConsumed) {
				return true, nil
			}
			return false, fmt.Errorf("totp: accept record: %w", perr)
		}
	}
	return false, nil
}

func cloneRecord(r *store.TOTPRecord) *store.TOTPRecord {
	if r == nil {
		return nil
	}
	out := *r
	out.SecretCiphertext = slices.Clone(r.SecretCiphertext)
	return &out
}
