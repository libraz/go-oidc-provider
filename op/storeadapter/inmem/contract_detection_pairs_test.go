package inmem_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/store/contract"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// The stores in this file are the controls for the harness cases that race
// two different operations, or two transactions, on one record. Each reads,
// decides and writes back [raceWindow] later; the operation it races lands
// half way through that window, so the write-back always loses it.

func TestContractDetectsLostPairs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		failing []string // under the entry point run invokes
		run     func(t *testing.T)
	}{
		{
			name: "UncheckedCommit",
			failing: []string{
				"TransactionRaces/AuthorizationCodeConsumeHasOneWinner",
				"TransactionRaces/RefreshRotationHasOneWinner",
				"TransactionRaces/PushedAuthRequestConsumeHasOneWinner",
				"TransactionRaces/AuthorizationCodeSaveHasOneWinner",
				"TransactionRaces/RefreshRotationRacingRevokeChainLeavesNoLiveDescendant",
				"TransactionRaces/RefreshRotationRacingRevokeByGrantLeavesNoLiveDescendant",
				"TransactionRaces/RefreshRotationRacingRevokeByClientLeavesNoLiveDescendant",
				"TransactionRaces/RefreshSaveRacingRevokeByGrantLeavesNoLiveDescendant",
				"TransactionRaces/RefreshSaveRacingRevokeByClientLeavesNoLiveDescendant",
				"TransactionRaces/GrantAmendNeverRestoresADeletedGrant",
			},
			run: func(t *testing.T) { contract.Run(t, lostPairFactory()) },
		},
		{
			name: "WriteBack",
			failing: []string{
				"ConsumedJTIStore/ConcurrentMarkOverExpiredMarkerHasOneWinner",
				"SessionStore/TouchNeverRestoresADeletedSession",
				"SessionStore/TouchNeverRestoresAForgottenSubjectsSession",
				"InteractionStore/CompareAndSwapRacingDeleteIfUnchangedHasOneWinner",
				"InteractionStore/CompareAndSwapNeverRestoresADeletedInteraction",
				"ClientRaces/RegisterHasOneWinner",
				"ClientRaces/UpdateNeverRestoresADeletedClient",
				"ClientRaces/CompareAndSwapNeverRestoresADeletedClient",
				"DeviceCodeStore/ConcurrentSaveOverExpiredUserCodeHasOneWinner",
				"CIBARequestStore/ConcurrentSaveOverExpiredIDHasOneWinner",
			},
			run: func(t *testing.T) { contract.Run(t, lostPairFactory()) },
		},
		{
			name: "RecoveryCodes",
			failing: []string{
				"ConcurrentConsumeKeepsEverySlot",
				"ConsumeRacingPutLeavesTheNewBatchWhole",
				"ConcurrentPutStoresOneBatch",
			},
			run: func(t *testing.T) {
				contract.RunRecoveryCodes(t, func(*testing.T) store.RecoveryStore {
					return writeBackRecovery{inmem.New().RecoveryCodes()}
				})
			},
		},
		{
			name:    "EmailOTPs",
			failing: []string{"ConsumeRacingFailureHasOneWinner", "ConcurrentFirstSendPastRetentionHasOneWinner"},
			run: func(t *testing.T) {
				contract.RunEmailOTPs(t, func(*testing.T) contract.EmailOTPBackend {
					clock := &mutableClock{now: contract.Reference}
					s := inmem.New(inmem.WithClock(clock))
					return contract.EmailOTPBackend{Store: writeBackEmailOTPs{s.EmailOTPs()}, Now: clock.Now}
				})
			},
		},
		{
			name:    "TOTPs",
			failing: []string{"AcceptRacingFailureKeepsTheStep"},
			run: func(t *testing.T) {
				contract.RunTOTPs(t, func(*testing.T) contract.TOTPBackend {
					return contract.TOTPBackend{Store: writeBackTOTPs{inmem.New().TOTPs()}}
				})
			},
		},
		{
			name:    "Passkeys",
			failing: []string{"AssertionNeverRestoresADeletedPasskey"},
			run: func(t *testing.T) {
				contract.RunPasskeys(t, func(*testing.T) store.PasskeyStore {
					return lateDeletePasskeys{checkThenPutPasskeys{inmem.New().Passkeys()}}
				})
			},
		},
		{
			name:    "AuthnLockouts",
			failing: []string{"ConcurrentFirstFailureHasOneWinner"},
			run: func(t *testing.T) {
				contract.RunAuthnLockouts(t, func(*testing.T) store.AuthnLockoutStore {
					return checkThenInsertLockouts{inmem.New().AuthnLockouts()}
				})
			},
		},
		{
			name: "SSF",
			failing: []string{
				"RescheduleNeverRestoresAnAcknowledgedEvent",
				"UpdateNeverRestoresADeletedStream",
				"CompareAndSwapNeverRestoresADeletedStream",
			},
			run: func(t *testing.T) {
				contract.RunSSF(t, func(t *testing.T) contract.SSFBackend {
					t.Helper()
					s := inmem.New()
					streams, ok := s.SSFStreams().(store.SSFStreamStoreCAS)
					if !ok {
						t.Fatal("the reference stream store has no CompareAndSwap")
					}
					return contract.SSFBackend{
						Streams: writeBackStreams{SSFStreamStoreCAS: streams, events: s.SSFEvents()},
						Events:  &writeBackEvents{SSFEventStore: s.SSFEvents(), held: map[string]*store.SSFEvent{}},
					}
				})
			},
		},
	}

	child := os.Getenv(detectionChildEnv) != ""
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if child {
				tc.run(t)
				return
			}
			for _, failing := range tc.failing {
				assertChildFails(t, failing, "")
			}
		})
	}
}

// afterRead lets the racing operation land between another's read and write.
func afterRead() { time.Sleep(raceWindow / 2) }

func lostPairFactory() contract.Factory {
	base := newFactory(contract.Reference)
	return func(t *testing.T) contract.Backend {
		t.Helper()
		b := base(t)
		b.Store = &lostPairStore{Store: b.Store}
		return b
	}
}

// lostPairStore serves the write-back substores below, and transactions that
// apply what they staged without looking at the records again.
type lostPairStore struct{ store.Store }

func (s *lostPairStore) RefreshTokens() store.RefreshTokenStore {
	return lateCascadeRefreshes{checkThenInsertRefreshes{RefreshTokenStore: s.Store.RefreshTokens()}}
}

func (s *lostPairStore) ConsumedJTIs() store.ConsumedJTIStore {
	return checkThenMarkJTIs{s.Store.ConsumedJTIs()}
}

func (s *lostPairStore) Sessions() store.SessionStore {
	return writeBackSessions{s.Store.Sessions().(store.SessionSubjectDeleter)} //nolint:forcetypeassert // the reference store.
}

func (s *lostPairStore) Interactions() store.InteractionStore {
	return writeBackInteractions{s.Store.Interactions()}
}

// ClientRegistry is the accessor through which the harness finds a registry
// that is not the store itself.
func (s *lostPairStore) ClientRegistry() (store.ClientRegistry, bool) {
	registry, ok := s.Store.(store.ClientRegistryCAS)
	return writeBackClients{registry}, ok
}

func (s *lostPairStore) DeviceCodes() store.DeviceCodeStore {
	return checkThenWriteDeviceCodes{DeviceCodeStore: s.Store.DeviceCodes()}
}

func (s *lostPairStore) CIBARequests() store.CIBARequestStore {
	return checkThenSaveCIBA{s.Store.CIBARequests()}
}

func (s *lostPairStore) Grants() store.GrantStore { return lateDeleteGrants{s.Store.Grants()} }

func (s *lostPairStore) BeginTx(context.Context) (store.Tx, error) {
	return &uncheckedTx{base: s.Store}, nil
}

// uncheckedTx decides from the committed records and applies its writes at
// Commit unconditionally.
type uncheckedTx struct {
	store.Tx
	base   store.Store
	staged []func() error
}

func (t *uncheckedTx) stage(write func() error) { t.staged = append(t.staged, write) }

func (t *uncheckedTx) Rollback() error { return nil }

func (t *uncheckedTx) Commit() error {
	time.Sleep(raceWindow)
	for _, write := range t.staged {
		err := write()
		if err != nil && !errors.Is(err, store.ErrAlreadyConsumed) && !errors.Is(err, store.ErrAlreadyExists) {
			return err
		}
	}
	return nil
}

func (t *uncheckedTx) AuthorizationCodes() store.AuthorizationCodeStore {
	return uncheckedCodes{AuthorizationCodeStore: t.base.AuthorizationCodes(), tx: t}
}

func (t *uncheckedTx) RefreshTokens() store.RefreshTokenStore {
	return uncheckedRefreshes{RefreshTokenStore: t.base.RefreshTokens(), tx: t}
}

func (t *uncheckedTx) PushedAuthRequests() store.PushedAuthRequestStore {
	return uncheckedPARs{PushedAuthRequestStore: t.base.PushedAuthRequests(), tx: t}
}

func (t *uncheckedTx) Grants() store.GrantStore {
	return uncheckedGrants{GrantStore: t.base.Grants(), tx: t}
}

type uncheckedGrants struct {
	store.GrantStore
	tx *uncheckedTx
}

func (g uncheckedGrants) Save(ctx context.Context, rec *store.Grant) error {
	g.tx.stage(func() error { return g.GrantStore.Save(ctx, rec) })
	return nil
}

type lateDeleteGrants struct{ store.GrantStore }

func (g lateDeleteGrants) Delete(ctx context.Context, id string) error {
	afterRead()
	return g.GrantStore.Delete(ctx, id)
}

type checkThenSaveCIBA struct{ store.CIBARequestStore }

func (c checkThenSaveCIBA) Save(ctx context.Context, req *store.CIBARequest) error {
	if _, err := c.FindByAuthReqID(ctx, req.ID); err == nil {
		return store.ErrAlreadyExists
	}
	time.Sleep(raceWindow)
	if err := c.CIBARequestStore.Save(ctx, req); !errors.Is(err, store.ErrAlreadyExists) {
		return err
	}
	return nil
}

type uncheckedCodes struct {
	store.AuthorizationCodeStore
	tx *uncheckedTx
}

func (c uncheckedCodes) Save(ctx context.Context, code *store.AuthorizationCode) error {
	if _, err := c.Find(ctx, code.ID); err == nil {
		return store.ErrAlreadyExists
	}
	c.tx.stage(func() error { return c.AuthorizationCodeStore.Save(ctx, code) })
	return nil
}

func (c uncheckedCodes) Consume(ctx context.Context, id string) (*store.AuthorizationCode, error) {
	got, err := c.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	if got.ConsumedAt != nil {
		return got, store.ErrAlreadyConsumed
	}
	c.tx.stage(func() error { _, err := c.AuthorizationCodeStore.Consume(ctx, id); return err })
	return got, nil
}

type uncheckedRefreshes struct {
	store.RefreshTokenStore
	tx *uncheckedTx
}

func (r uncheckedRefreshes) Save(ctx context.Context, token *store.RefreshToken) error {
	detached := *token
	detached.ParentID = nil // as in checkThenInsertRefreshes
	r.tx.stage(func() error { return r.RefreshTokenStore.Save(ctx, &detached) })
	return nil
}

func (r uncheckedRefreshes) Consume(ctx context.Context, id string) (*store.RefreshToken, error) {
	got, err := r.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	if got.ConsumedAt != nil {
		return got, store.ErrAlreadyConsumed
	}
	r.tx.stage(func() error { _, err := r.RefreshTokenStore.Consume(ctx, id); return err })
	return got, nil
}

type uncheckedPARs struct {
	store.PushedAuthRequestStore
	tx *uncheckedTx
}

func (p uncheckedPARs) Consume(ctx context.Context, uri string) (*store.PushedAuthRequest, error) {
	got, err := p.Find(ctx, uri)
	if err != nil {
		return nil, store.ErrAlreadyConsumed
	}
	p.tx.stage(func() error { _, err := p.PushedAuthRequestStore.Consume(ctx, uri); return err })
	return got, nil
}

// lateCascadeRefreshes delays the cascades by grant and by client as
// checkThenInsertRefreshes delays RevokeChain.
type lateCascadeRefreshes struct{ checkThenInsertRefreshes }

func (r lateCascadeRefreshes) RevokeByGrant(ctx context.Context, grantID string) error {
	afterRead()
	return r.RefreshTokenStore.RevokeByGrant(ctx, grantID)
}

func (r lateCascadeRefreshes) RevokeByClient(ctx context.Context, clientID string) error {
	afterRead()
	return r.RefreshTokenStore.(store.RevokeByClient).RevokeByClient(ctx, clientID) //nolint:forcetypeassert // the reference store.
}

type checkThenMarkJTIs struct{ store.ConsumedJTIStore }

func (j checkThenMarkJTIs) Mark(ctx context.Context, jti string, expiresAt time.Time) error {
	if live, err := j.Has(ctx, jti); err != nil || live {
		return errors.Join(err, store.ErrAlreadyConsumed)
	}
	time.Sleep(raceWindow)
	if err := j.ConsumedJTIStore.Mark(ctx, jti, expiresAt); !errors.Is(err, store.ErrAlreadyConsumed) {
		return err
	}
	return nil
}

type writeBackSessions struct{ store.SessionSubjectDeleter }

func (s writeBackSessions) Touch(ctx context.Context, id string, expiresAt, updatedAt time.Time) error {
	current, err := s.Find(ctx, id)
	if err != nil {
		return err
	}
	time.Sleep(raceWindow)
	current.ExpiresAt, current.UpdatedAt = expiresAt, updatedAt
	return s.Save(ctx, current)
}

func (s writeBackSessions) Delete(ctx context.Context, id string) error {
	afterRead()
	return s.SessionSubjectDeleter.Delete(ctx, id)
}

func (s writeBackSessions) DeleteBySubject(ctx context.Context, subject string) error {
	afterRead()
	return s.SessionSubjectDeleter.DeleteBySubject(ctx, subject)
}

type writeBackInteractions struct{ store.InteractionStore }

func (s writeBackInteractions) unchanged(ctx context.Context, previous *store.Interaction) error {
	current, err := s.Find(ctx, previous.ID)
	if err != nil {
		return err
	}
	if !bytes.Equal(current.RawState, previous.RawState) {
		return store.ErrConflict
	}
	return nil
}

func (s writeBackInteractions) CompareAndSwap(ctx context.Context, previous, next *store.Interaction) error {
	if err := s.unchanged(ctx, previous); err != nil {
		return err
	}
	time.Sleep(raceWindow)
	return s.Save(ctx, next)
}

func (s writeBackInteractions) DeleteIfUnchanged(ctx context.Context, previous *store.Interaction) error {
	if err := s.unchanged(ctx, previous); err != nil {
		return err
	}
	return s.Delete(ctx, previous.ID)
}

func (s writeBackInteractions) Delete(ctx context.Context, id string) error {
	afterRead()
	return s.InteractionStore.Delete(ctx, id)
}

type writeBackClients struct{ store.ClientRegistryCAS }

func (s writeBackClients) put(ctx context.Context, c *store.Client) error {
	time.Sleep(raceWindow)
	if err := s.ClientRegistryCAS.RegisterClient(ctx, c); !errors.Is(err, store.ErrAlreadyExists) {
		return err
	}
	return s.ClientRegistryCAS.UpdateClient(ctx, c)
}

func (s writeBackClients) RegisterClient(ctx context.Context, c *store.Client) error {
	if _, err := s.GetClient(ctx, c.ID); err == nil {
		return store.ErrAlreadyExists
	}
	return s.put(ctx, c)
}

func (s writeBackClients) UpdateClient(ctx context.Context, c *store.Client) error {
	if _, err := s.GetClient(ctx, c.ID); err != nil {
		return err
	}
	return s.put(ctx, c)
}

func (s writeBackClients) CompareAndSwapClient(
	ctx context.Context, c *store.Client, _, _ *store.RegistrationAccessToken,
) error {
	return s.UpdateClient(ctx, c)
}

func (s writeBackClients) DeleteClient(ctx context.Context, id string) error {
	afterRead()
	return s.ClientRegistryCAS.DeleteClient(ctx, id)
}

// writeBackRecovery stores a redeemed batch back whole, and replaces a batch
// slot by slot without removing the slots the new one does not have.
type writeBackRecovery struct{ store.RecoveryStore }

func (s writeBackRecovery) Put(ctx context.Context, b *store.RecoveryBatch) error {
	// The longer batch lands first, so the shorter one leaves its tail.
	time.Sleep(raceWindow / time.Duration(len(b.Codes)))
	merged := *b
	if current, err := s.Get(ctx, b.Subject); err == nil && len(current.Codes) > len(b.Codes) {
		merged.Codes = append(append([]store.RecoveryCode{}, b.Codes...), current.Codes[len(b.Codes):]...)
	}
	return s.RecoveryStore.Put(ctx, &merged)
}

func (s writeBackRecovery) Consume(ctx context.Context, b *store.RecoveryBatch, index int) error {
	current, err := s.Get(ctx, b.Subject)
	if err != nil {
		return err
	}
	if !current.Codes[index].ConsumedAt.IsZero() || current.Codes[index].Hash != b.Codes[index].Hash {
		return store.ErrAlreadyConsumed
	}
	time.Sleep(raceWindow)
	current.Codes[index].ConsumedAt = contract.Reference
	return s.RecoveryStore.Put(ctx, current)
}

type writeBackEmailOTPs struct{ store.EmailOTPStore }

func (s writeBackEmailOTPs) CompareAndSwap(ctx context.Context, previous, next *store.EmailOTPRecord) error {
	current, err := s.Get(ctx, next.Subject)
	switch {
	case previous == nil && err == nil:
		return store.ErrAlreadyConsumed
	case previous != nil && (err != nil || current.Version != previous.Version):
		return store.ErrAlreadyConsumed
	}
	time.Sleep(raceWindow)
	return s.Put(ctx, next)
}

func (s writeBackEmailOTPs) Consume(ctx context.Context, r *store.EmailOTPRecord) error {
	afterRead()
	return s.EmailOTPStore.Consume(ctx, r)
}

type writeBackTOTPs struct{ store.TOTPStore }

func (s writeBackTOTPs) CompareAndSwap(ctx context.Context, previous, next *store.TOTPRecord) error {
	current, err := s.Get(ctx, next.Subject)
	if err != nil {
		return err
	}
	if current.Version != previous.Version {
		return store.ErrAlreadyConsumed
	}
	time.Sleep(raceWindow)
	return s.Put(ctx, next)
}

func (s writeBackTOTPs) Accept(ctx context.Context, r *store.TOTPRecord) error {
	afterRead()
	return s.TOTPStore.Accept(ctx, r)
}

type lateDeletePasskeys struct{ checkThenPutPasskeys }

func (s lateDeletePasskeys) Delete(ctx context.Context, credentialID []byte) error {
	afterRead()
	return s.PasskeyStore.Delete(ctx, credentialID)
}

type checkThenInsertLockouts struct{ store.AuthnLockoutStore }

func (s checkThenInsertLockouts) CompareAndSwap(
	ctx context.Context, expectedVersion uint64, next *store.AuthnLockoutRecord,
) (bool, error) {
	if expectedVersion != 0 {
		return s.AuthnLockoutStore.CompareAndSwap(ctx, expectedVersion, next)
	}
	if _, err := s.Get(ctx, next.Subject); err == nil {
		return false, nil
	}
	time.Sleep(raceWindow)
	_, err := s.AuthnLockoutStore.CompareAndSwap(ctx, 0, next)
	return true, err
}

// writeBackEvents puts an event back when it is gone by the time its new
// attempt is written.
type writeBackEvents struct {
	store.SSFEventStore
	mu   sync.Mutex
	held map[string]*store.SSFEvent
}

func (s *writeBackEvents) Enqueue(ctx context.Context, ev *store.SSFEvent) error {
	s.mu.Lock()
	s.held[ev.JTI] = ev
	s.mu.Unlock()
	return s.SSFEventStore.Enqueue(ctx, ev)
}

func (s *writeBackEvents) Reschedule(ctx context.Context, jti string, next time.Time, attempts int) error {
	if err := s.SSFEventStore.Reschedule(ctx, jti, next, attempts); err != nil {
		return err
	}
	time.Sleep(raceWindow)
	s.mu.Lock()
	ev := s.held[jti]
	s.mu.Unlock()
	if err := s.SSFEventStore.Enqueue(ctx, ev); !errors.Is(err, store.ErrAlreadyExists) {
		return err
	}
	return nil
}

func (s *writeBackEvents) Ack(ctx context.Context, streamID string, jtis []string) error {
	afterRead()
	return s.SSFEventStore.Ack(ctx, streamID, jtis)
}

type writeBackStreams struct {
	store.SSFStreamStoreCAS
	events store.SSFEventStore
}

func (s writeBackStreams) Update(ctx context.Context, next *store.SSFStream, notice *store.SSFEvent) error {
	if _, err := s.Get(ctx, next.ID); err != nil {
		return err
	}
	time.Sleep(raceWindow)
	err := s.SSFStreamStoreCAS.Update(ctx, next, notice)
	if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return errors.Join(s.Create(ctx, next), s.events.Enqueue(ctx, notice))
}

func (s writeBackStreams) CompareAndSwap(ctx context.Context, _, next *store.SSFStream, notice *store.SSFEvent) error {
	return s.Update(ctx, next, notice)
}

func (s writeBackStreams) Delete(ctx context.Context, id string) error {
	afterRead()
	return s.SSFStreamStoreCAS.Delete(ctx, id)
}
