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
		p, err := verifyOnce(ctx, st, v, subject, code, admit)
		if err != nil {
			return nil, err
		}
		if p.lost {
			wrong = wrong || p.verdict != nil
			continue
		}
		if wrong && errors.Is(p.verdict, ErrLocked) {
			return p.res, errLockEngaged
		}
		return p.res, p.verdict
	}
	return nil, ErrRetry
}

// pass is the outcome of one [verifyOnce].
type pass struct {
	res *Result

	// verdict is the verifier's sentinel, nil for a correct code.
	verdict error

	// lost reports that another writer committed first.
	lost bool
}

// verifyOnce is one pass of [VerifyAndRecord]: read, verify, admit, persist.
func verifyOnce(ctx context.Context, st store.TOTPStore, v *Verifier, subject, code string, admit func() error) (pass, error) {
	rec, err := loadRecord(ctx, st, subject)
	if err != nil {
		return pass{}, err
	}
	if rec == nil {
		return pass{}, authn.ErrFactorNotEnrolled
	}
	previous := cloneRecord(rec)
	res, verdict := v.Verify(ctx, rec, code)
	if verdict == nil && admit != nil {
		if err := admit(); err != nil {
			return pass{}, err
		}
	}
	lost, err := persistOutcome(ctx, st, previous, res, verdict)
	return pass{res: res, verdict: verdict, lost: lost}, err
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
