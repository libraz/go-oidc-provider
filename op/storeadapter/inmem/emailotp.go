package inmem

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/storeadapter/patterns"
)

// emailOTPStore is the in-memory reference implementation of
// [store.EmailOTPStore]. It mirrors the contract used by the other
// inmem substores: every Get clones the record so callers may mutate
// it freely, and every Put clones the supplied pointer so a later
// mutation by the caller does not leak into the map.
//
// Records whose retention horizon is at or before [Clock.Now()] are
// treated as absent: Get returns [store.ErrNotFound]. The horizon is
// [store.EmailOTPRecord.RetainUntil] (falling back to ExpiresAt when
// RetainUntil is zero) so the rate-limit / brute-force counters outlive
// the code's ExpiresAt — an expired code is still rejected by Consume /
// the verifier, but its counters remain readable while any window is
// live. The stale record is left in the map for diagnostic purposes;
// production backends typically run a sweeper, but the reference
// implementation deliberately omits one to keep the surface tiny.
type emailOTPStore struct {
	clock    Clock
	mu       sync.RWMutex
	m        map[string]*store.EmailOTPRecord
	versions *mfaVersionAllocator
}

func newEmailOTPStore(c Clock, versions ...*mfaVersionAllocator) *emailOTPStore {
	allocator := newMFAVersionAllocator()
	if len(versions) > 0 && versions[0] != nil {
		allocator = versions[0]
	}
	return &emailOTPStore{clock: c, m: make(map[string]*store.EmailOTPRecord), versions: allocator}
}

// Get implements [store.EmailOTPStore].
func (s *emailOTPStore) Get(_ context.Context, subject string) (*store.EmailOTPRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.m[subject]
	if !ok {
		return nil, store.ErrNotFound
	}
	if emailOTPExpired(rec, s.clock.Now()) {
		return nil, store.ErrNotFound
	}
	return cloneEmailOTPRecord(rec), nil
}

// Put implements [store.EmailOTPStore]. The reference implementation has
// upsert semantics: a record at the same Subject is overwritten in
// place, matching the contract documented on the interface.
func (s *emailOTPStore) Put(_ context.Context, r *store.EmailOTPRecord) error {
	if r == nil {
		return errors.New("inmem: nil email otp record")
	}
	if r.Subject == "" {
		return errors.New("inmem: email otp record missing Subject")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.putNextLocked(cloneEmailOTPRecord(r))
}

// CompareAndSwap implements [store.EmailOTPStore].
func (s *emailOTPStore) CompareAndSwap(_ context.Context, previous, next *store.EmailOTPRecord) error {
	if next == nil || next.Subject == "" {
		return errors.New("inmem: invalid email otp compare-and-swap record")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.m[next.Subject]
	if previous == nil {
		if ok && !emailOTPExpired(current, s.clock.Now()) {
			return store.ErrAlreadyConsumed
		}
		return s.putNextLocked(cloneEmailOTPRecord(next))
	}
	if previous.Subject != next.Subject {
		return errors.New("inmem: invalid email otp compare-and-swap record")
	}
	if next.Version != previous.Version || !validMFARecordVersion(previous.Version) {
		return store.ErrAlreadyConsumed
	}
	if !ok || current.Version != previous.Version || !reflect.DeepEqual(current, previous) {
		return store.ErrAlreadyConsumed
	}
	return s.putNextLocked(cloneEmailOTPRecord(next))
}

// putNextLocked stamps the next version on stored, an already-owned copy, and
// stores it under its Subject. The caller must hold s.mu for writing.
func (s *emailOTPStore) putNextLocked(stored *store.EmailOTPRecord) error {
	version, err := s.versions.next()
	if err != nil {
		return err
	}
	stored.Version = version
	s.m[stored.Subject] = stored
	return nil
}

// Consume implements [store.EmailOTPStore].
func (s *emailOTPStore) Consume(_ context.Context, r *store.EmailOTPRecord) error {
	if r == nil {
		return errors.New("inmem: nil email otp record")
	}
	if !validMFARecordVersion(r.Version) {
		return store.ErrAlreadyConsumed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.m[r.Subject]
	if !ok {
		return store.ErrNotFound
	}
	if isExpired(current.ExpiresAt, s.clock) {
		return store.ErrNotFound
	}
	if current.Version != r.Version {
		return store.ErrAlreadyConsumed
	}
	if !current.ConsumedAt.IsZero() {
		return store.ErrAlreadyConsumed
	}
	// Consume receives the record after the verifier has stamped ConsumedAt
	// and cleared the failed-attempt state. Version plus the immutable code
	// material bind it to the exact challenge snapshot; requiring every
	// mutable counter to remain equal would reject a valid code after one
	// earlier typo.
	if !slices.Equal(current.CodeSalt, r.CodeSalt) || !slices.Equal(current.CodeHash, r.CodeHash) {
		return store.ErrAlreadyConsumed
	}
	stored := cloneEmailOTPRecord(r)
	// Marking the challenge is this method's job: a record the caller
	// left unstamped must not be written back as still-consumable, or
	// Consume reports success while the next reader can redeem it again.
	if stored.ConsumedAt.IsZero() {
		stored.ConsumedAt = s.clock.Now()
	}
	return s.putNextLocked(stored)
}

// Delete implements [store.EmailOTPStore].
func (s *emailOTPStore) Delete(_ context.Context, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[subject]; !ok {
		return store.ErrNotFound
	}
	delete(s.m, subject)
	return nil
}

func emailOTPExpired(rec *store.EmailOTPRecord, now time.Time) bool {
	if rec == nil {
		return true
	}
	horizon := rec.RetainUntil
	if horizon.IsZero() {
		horizon = rec.ExpiresAt
	}
	return patterns.IsExpiredInclusive(horizon, now)
}

func cloneEmailOTPRecord(r *store.EmailOTPRecord) *store.EmailOTPRecord {
	if r == nil {
		return nil
	}
	out := *r
	out.CodeSalt = slices.Clone(r.CodeSalt)
	out.CodeHash = slices.Clone(r.CodeHash)
	return &out
}
