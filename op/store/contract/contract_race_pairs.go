package contract

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// This file races two different operations on one record, and one operation
// over a record that has expired. Racing a method against itself does not show
// either: an update that writes its whole snapshot back puts a deleted record
// in place again, and a takeover of a stale marker is a decision of its own.

//nolint:gochecknoglobals // sub-test table; declared once so [Run] can iterate.
var clientRaceCases = []subtest{
	{"RegisterHasOneWinner", raceClientRegister},
	{"UpdateNeverRestoresADeletedClient", raceClientUpdateDelete},
	{"CompareAndSwapNeverRestoresADeletedClient", raceClientCASDelete},
}

// raceWithDelete races write i against remove i for several records at once
// and then requires gone to find none of them. A write that lost may report
// that the record is gone or has changed.
func raceWithDelete(t *testing.T, warm func(), write, remove, find func(i int) error) {
	t.Helper()
	errs := race(warm, append(everyRacer(write), everyRacer(remove)...)...)
	for i := range concurrentRacers {
		writeErr, removeErr := errs[i], errs[concurrentRacers+i]
		if writeErr != nil && !errors.Is(writeErr, store.ErrNotFound) && !errors.Is(writeErr, store.ErrConflict) {
			t.Fatalf("write %d racing a delete: want nil, ErrNotFound or ErrConflict, got %v", i, writeErr)
		}
		if removeErr != nil {
			t.Fatalf("delete %d racing a write: %v", i, removeErr)
		}
		if err := find(i); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("record %d after its delete returned nil: want ErrNotFound, got %v", i, err)
		}
	}
}

func roundID(prefix string, round, i int) string {
	return prefix + "-" + strconv.Itoa(round) + "-" + strconv.Itoa(i)
}

// --- replay markers ------------------------------------------------------------

// jtiConcurrentExpiredTakeover marks one jti from several callers while an
// expired marker for it is still stored: one caller takes it over.
func jtiConcurrentExpiredTakeover(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	jtis := b.Store.ConsumedJTIs()
	for round := range pairRounds {
		jti := "jti-takeover-" + strconv.Itoa(round)
		if err := jtis.Mark(ctx, jti, b.Now().Add(-time.Hour)); err != nil {
			t.Fatalf("expired Mark: %v", err)
		}
		errs := race(
			func() { _, _ = jtis.Has(ctx, jti+"-warmup") },
			everyRacer(func(int) error { return jtis.Mark(ctx, jti, b.Now().Add(time.Hour)) })...,
		)
		assertOneConsumeWinner(t, "ConsumedJTIs().Mark over an expired marker", errs)
	}
}

// --- sessions ------------------------------------------------------------------

func sessionTouchRacingDelete(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	sessions := b.Store.Sessions()
	raceSessionTouch(t, b, func(s *store.Session) error { return sessions.Delete(ctx, s.ID) })
}

func sessionTouchRacingDeleteBySubject(t *testing.T, f Factory) {
	b := f(t)
	deleter := requireSessionSubjectDeleter(t, b.Store)
	ctx := context.Background()
	raceSessionTouch(t, b, func(s *store.Session) error { return deleter.DeleteBySubject(ctx, s.Subject) })
}

// raceSessionTouch extends sessions while they are removed: a session that was
// signed out must not come back.
func raceSessionTouch(t *testing.T, b Backend, remove func(*store.Session) error) {
	t.Helper()
	ctx := context.Background()
	sessions := b.Store.Sessions()
	for round := range pairRounds {
		held := make([]*store.Session, concurrentRacers)
		for i := range held {
			s := newSession(b.Now(), roundID("sess-touch-delete", round, i))
			s.Subject = "sub-" + s.ID
			s.ChooserGroupID = "cg-" + s.ID
			if err := sessions.Save(ctx, s); err != nil {
				t.Fatalf("Save: %v", err)
			}
			held[i] = s
		}
		raceWithDelete(t,
			func() { _, _ = sessions.Find(ctx, "sess-touch-delete-warmup") },
			func(i int) error {
				return sessions.Touch(ctx, held[i].ID, b.Now().Add(2*time.Hour), b.Now().Add(time.Minute))
			},
			func(i int) error { return remove(held[i]) },
			func(i int) error { _, err := sessions.Find(ctx, held[i].ID); return err },
		)
		for _, s := range held {
			assertChooserGroupOmits(t, sessions, s.ChooserGroupID, s.ID)
		}
	}
}

// --- interactions --------------------------------------------------------------

// interactionCASRacingDeleteIfUnchanged gives a swap and a conditional delete
// the same state to start from: only one of them may apply.
func interactionCASRacingDeleteIfUnchanged(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	for round := range pairRounds {
		cas, stored := seedRacedInteraction(t, b.Store.Interactions(), b.Now(), "i-swap-delete-"+strconv.Itoa(round))
		errs := race(
			func() { _, _ = cas.Find(ctx, "i-swap-delete-warmup") },
			func() error { return cas.CompareAndSwap(ctx, stored, advancedInteraction(stored)) },
			func() error { return cas.DeleteIfUnchanged(ctx, stored) },
		)
		winner := assertOneWinner(t, "CompareAndSwap racing DeleteIfUnchanged", errs)
		if loser := errs[1-winner]; !errors.Is(loser, store.ErrConflict) && !errors.Is(loser, store.ErrNotFound) {
			t.Fatalf("loser: want ErrConflict or ErrNotFound, got %v", loser)
		}
		_, err := cas.Find(ctx, stored.ID)
		if swapped := winner == 0; swapped && err != nil || !swapped && !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("Find after the race (swap applied: %t) = %v", swapped, err)
		}
	}
}

func interactionCASRacingDelete(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	for round := range pairRounds {
		var cas store.InteractionStoreCAS
		held := make([]*store.Interaction, concurrentRacers)
		for i := range held {
			cas, held[i] = seedRacedInteraction(t, b.Store.Interactions(), b.Now(), roundID("i-swap-remove", round, i))
		}
		raceWithDelete(t,
			func() { _, _ = cas.Find(ctx, "i-swap-remove-warmup") },
			func(i int) error { return cas.CompareAndSwap(ctx, held[i], advancedInteraction(held[i])) },
			func(i int) error { return cas.Delete(ctx, held[i].ID) },
			func(i int) error { _, err := cas.Find(ctx, held[i].ID); return err },
		)
	}
}

func advancedInteraction(from *store.Interaction) *store.Interaction {
	next := *from
	next.Step = "done"
	next.RawState = []byte(`{"step":"done"}`)
	return &next
}

// --- clients -------------------------------------------------------------------

func raceClientRegister(t *testing.T, f Factory) {
	b := f(t)
	reg := requireRegistry(t, b.Store)
	ctx := context.Background()
	for round := range pairRounds {
		id := "client-race-" + strconv.Itoa(round)
		name := func(i int) string { return "racer-" + strconv.Itoa(i) }
		errs := race(
			func() { _, _ = reg.GetClient(ctx, id+"-warmup") },
			everyRacer(func(i int) error {
				return reg.RegisterClient(ctx, &store.Client{ID: id, ClientName: name(i)})
			})...,
		)
		winner := assertOneWinner(t, "RegisterClient", errs)
		assertLosersHear(t, "RegisterClient", errs, store.ErrAlreadyExists)
		got, err := reg.GetClient(ctx, id)
		if err != nil {
			t.Fatalf("GetClient: %v", err)
		}
		if got.ClientName != name(winner) {
			t.Fatalf("stored client is %q, want the winner %q", got.ClientName, name(winner))
		}
	}
}

func raceClientUpdateDelete(t *testing.T, f Factory) {
	b := f(t)
	reg := requireRegistry(t, b.Store)
	ctx := context.Background()
	for round := range pairRounds {
		id := func(i int) string { return roundID("client-update-delete", round, i) }
		for i := range concurrentRacers {
			if err := reg.RegisterClient(ctx, &store.Client{ID: id(i), ClientName: "before"}); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
		}
		raceWithDelete(t,
			func() { _, _ = reg.GetClient(ctx, "client-update-delete-warmup") },
			func(i int) error { return reg.UpdateClient(ctx, &store.Client{ID: id(i), ClientName: "after"}) },
			func(i int) error { return reg.DeleteClient(ctx, id(i)) },
			func(i int) error { _, err := reg.GetClient(ctx, id(i)); return err },
		)
	}
}

func raceClientCASDelete(t *testing.T, f Factory) {
	b := f(t)
	cas := requireCapability[store.ClientRegistryCAS](t, requireRegistry(t, b.Store))
	rats := requireRATStore(t, b.Store)
	ctx := context.Background()
	for round := range pairRounds {
		id := func(i int) string { return roundID("client-swap-delete", round, i) }
		previous := make([]*store.RegistrationAccessToken, concurrentRacers)
		for i := range concurrentRacers {
			if err := cas.RegisterClient(ctx, &store.Client{ID: id(i), ClientName: "before"}); err != nil {
				t.Fatalf("RegisterClient: %v", err)
			}
			previous[i] = newRAT(b.Now(), id(i), "before-"+id(i))
			if err := rats.Put(ctx, previous[i]); err != nil {
				t.Fatalf("Put token: %v", err)
			}
		}
		raceWithDelete(t,
			func() { _, _ = cas.GetClient(ctx, "client-swap-delete-warmup") },
			func(i int) error {
				next := newRAT(b.Now(), id(i), "after-"+id(i))
				return cas.CompareAndSwapClient(ctx, &store.Client{ID: id(i), ClientName: "after"}, previous[i], next)
			},
			func(i int) error { return cas.DeleteClient(ctx, id(i)) },
			func(i int) error { _, err := cas.GetClient(ctx, id(i)); return err },
		)
	}
}

// --- recovery codes ------------------------------------------------------------

// recoveryBatchOf is a batch of n codes whose hashes no other tag shares.
func recoveryBatchOf(subject, tag string, n int) *store.RecoveryBatch {
	b := &store.RecoveryBatch{Subject: subject, GeneratedAt: Reference}
	for i := range n {
		b.Codes = append(b.Codes, store.RecoveryCode{Hash: tag + "-" + strconv.Itoa(i)})
	}
	return b
}

// recoveryConcurrentSlots redeems every slot of one batch at once: a store
// that writes the batch back whole loses all but the last.
func recoveryConcurrentSlots(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	for round := range pairRounds {
		seed := recoveryBatchOf("slots-"+strconv.Itoa(round), "code", concurrentRacers)
		if err := s.Put(ctx, seed); err != nil {
			t.Fatalf("Put: %v", err)
		}
		errs := race(
			func() { _, _ = s.Get(ctx, "slots-warmup") },
			everyRacer(func(i int) error { return s.Consume(ctx, cloneContractBatch(seed), i) })...,
		)
		assertWinners(t, "Consume of different slots", errs, concurrentRacers)
		got, err := s.Get(ctx, seed.Subject)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		for i, code := range got.Codes {
			if code.ConsumedAt.IsZero() {
				t.Fatalf("slot %d reads unredeemed after its Consume returned nil", i)
			}
		}
	}
}

// recoveryConsumeRacingPut redeems a code while its batch is replaced: the new
// batch must be stored whole, with every code of it still unused.
func recoveryConsumeRacingPut(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	for round := range pairRounds {
		subject := "regenerate-" + strconv.Itoa(round)
		old, fresh := recoveryBatchOf(subject, "old", concurrentRacers), recoveryBatchOf(subject, "new", concurrentRacers)
		if err := s.Put(ctx, old); err != nil {
			t.Fatalf("Put: %v", err)
		}
		errs := race(
			func() { _, _ = s.Get(ctx, "regenerate-warmup") },
			append(
				everyRacer(func(i int) error { return s.Consume(ctx, cloneContractBatch(old), i) }),
				func() error { return s.Put(ctx, fresh) },
			)...,
		)
		if err := errs[concurrentRacers]; err != nil {
			t.Fatalf("Put racing Consume: %v", err)
		}
		assertLosersHear(t, "Consume racing Put", errs[:concurrentRacers], store.ErrAlreadyConsumed)
		assertWholeBatch(t, s, fresh)
	}
}

// recoveryConcurrentPut stores two batches at once, for a subject without one
// and for one that has one: the stored batch is one of the two, never a
// mixture that leaves codes of both redeemable.
func recoveryConcurrentPut(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	for round := range pairRounds {
		subject := "two-puts-" + strconv.Itoa(round)
		raceTwoPuts(t, s, subject)
		raceTwoPuts(t, s, subject)
	}
}

func raceTwoPuts(t *testing.T, s store.RecoveryStore, subject string) {
	t.Helper()
	ctx := context.Background()
	short, long := recoveryBatchOf(subject, "a", 3), recoveryBatchOf(subject, "b", 6)
	errs := race(
		func() { _, _ = s.Get(ctx, "two-puts-warmup") },
		func() error { return s.Put(ctx, short) },
		func() error { return s.Put(ctx, long) },
	)
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("two Puts at once: %v", err)
	}
	got, err := s.Get(ctx, subject)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	want := long
	if len(got.Codes) == len(short.Codes) {
		want = short
	}
	assertWholeBatch(t, s, want)
}

// assertWholeBatch requires the stored batch to be want, with no code used.
func assertWholeBatch(t *testing.T, s store.RecoveryStore, want *store.RecoveryBatch) {
	t.Helper()
	got, err := s.Get(context.Background(), want.Subject)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !slices.EqualFunc(got.Codes, want.Codes, func(a, b store.RecoveryCode) bool {
		return a.Hash == b.Hash && a.ConsumedAt.IsZero() == b.ConsumedAt.IsZero()
	}) {
		t.Fatalf("stored batch is %+v, want %+v", got.Codes, want.Codes)
	}
}

// --- email and time-based codes --------------------------------------------------

// emailOTPConsumeRacingFailure redeems a challenge while wrong codes are
// counted from the same snapshot: the redemption must survive.
func emailOTPConsumeRacingFailure(t *testing.T, b EmailOTPBackend) {
	t.Helper()
	ctx := context.Background()
	for round := range pairRounds {
		seed := emailOTPContractRecord(b.Now())
		seed.Subject = "otp-failure-" + strconv.Itoa(round)
		if err := b.Store.Put(ctx, seed); err != nil {
			t.Fatalf("Put: %v", err)
		}
		current, err := b.Store.Get(ctx, seed.Subject)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		errs := race(
			func() { _, _ = b.Store.Get(ctx, "otp-failure-warmup") },
			append(
				everyRacer(func(i int) error {
					next := *current
					next.FailedCount += i + 1
					return b.Store.CompareAndSwap(ctx, current, &next)
				}),
				func() error {
					used := *current
					used.ConsumedAt = b.Now()
					return b.Store.Consume(ctx, &used)
				},
			)...,
		)
		winner := assertOneWinner(t, "Consume racing CompareAndSwap", errs)
		assertLosersHear(t, "Consume racing CompareAndSwap", errs, store.ErrAlreadyConsumed)
		got, err := b.Store.Get(ctx, seed.Subject)
		if err != nil {
			t.Fatalf("Get after the race: %v", err)
		}
		if consumed := winner == concurrentRacers; got.ConsumedAt.IsZero() == consumed {
			t.Fatalf("ConsumedAt = %v, want the outcome of the write that succeeded (Consume: %t)", got.ConsumedAt, consumed)
		}
	}
}

// emailOTPConcurrentReclaim reserves a first send from several callers while a
// record past its retention is still stored.
func emailOTPConcurrentReclaim(t *testing.T, b EmailOTPBackend) {
	t.Helper()
	ctx := context.Background()
	now := b.Now()
	for round := range pairRounds {
		stale := emailOTPContractRecord(now.Add(-48 * time.Hour))
		stale.Subject = "otp-reclaim-" + strconv.Itoa(round)
		if err := b.Store.Put(ctx, stale); err != nil {
			t.Fatalf("Put: %v", err)
		}
		errs := race(
			func() { _, _ = b.Store.Get(ctx, "otp-reclaim-warmup") },
			everyRacer(func(i int) error {
				next := emailOTPContractRecord(now)
				next.Subject = stale.Subject
				next.CodeHash = []byte(strconv.Itoa(i))
				return b.Store.CompareAndSwap(ctx, nil, next)
			})...,
		)
		winner := assertOneWinner(t, "a first send over an expired record", errs)
		assertLosersHear(t, "a first send over an expired record", errs, store.ErrAlreadyConsumed)
		got, err := b.Store.Get(ctx, stale.Subject)
		if err != nil {
			t.Fatalf("Get after the race: %v", err)
		}
		if string(got.CodeHash) != strconv.Itoa(winner) {
			t.Fatalf("stored challenge %q, want the winner's (%d)", got.CodeHash, winner)
		}
	}
}

// totpAcceptRacingFailure accepts a step while wrong codes are counted from
// the same snapshot: the accepted step must survive.
func totpAcceptRacingFailure(t *testing.T, b TOTPBackend) {
	t.Helper()
	ctx := context.Background()
	for round := range pairRounds {
		seed := totpContractRecord()
		seed.Subject = "totp-failure-" + strconv.Itoa(round)
		if err := b.Store.Put(ctx, seed); err != nil {
			t.Fatalf("Put: %v", err)
		}
		current, err := b.Store.Get(ctx, seed.Subject)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		step := current.LastAcceptedStep + 1
		errs := race(
			func() { _, _ = b.Store.Get(ctx, "totp-failure-warmup") },
			append(
				everyRacer(func(i int) error {
					next := *current
					next.FailedCount += i + 1
					return b.Store.CompareAndSwap(ctx, current, &next)
				}),
				func() error {
					accepted := *current
					accepted.LastAcceptedStep = step
					return b.Store.Accept(ctx, &accepted)
				},
			)...,
		)
		assertLosersHear(t, "Accept racing CompareAndSwap", errs, store.ErrAlreadyConsumed)
		got, err := b.Store.Get(ctx, seed.Subject)
		if err != nil {
			t.Fatalf("Get after the race: %v", err)
		}
		if accepted := errs[concurrentRacers] == nil; accepted != (got.LastAcceptedStep == step) {
			t.Fatalf("LastAcceptedStep = %d after Accept of %d (applied: %t)", got.LastAcceptedStep, step, accepted)
		}
	}
}

// --- passkeys and lockout --------------------------------------------------------

func passkeyAssertionRacingDelete(t *testing.T, s store.PasskeyStore) {
	t.Helper()
	ctx := context.Background()
	for round := range pairRounds {
		id := func(i int) []byte { return []byte(roundID("credential-delete", round, i)) }
		for i := range concurrentRacers {
			rec := passkeyContractRecord()
			rec.CredentialID = id(i)
			if err := s.Put(ctx, rec); err != nil {
				t.Fatalf("Put: %v", err)
			}
		}
		expected := passkeyContractRecord().SignCount
		raceWithDelete(t,
			func() { _, _ = s.Get(ctx, []byte("credential-delete-warmup")) },
			func(i int) error {
				_, err := s.UpdateAssertion(ctx, id(i), store.PasskeyAssertionUpdate{
					ExpectedSignCount: expected,
					SignCount:         expected + 1,
				})
				return err
			},
			func(i int) error { return s.Delete(ctx, id(i)) },
			func(i int) error { _, err := s.Get(ctx, id(i)); return err },
		)
	}
}

// authnLockoutConcurrentInsert counts the first failure of a subject from
// several callers: there is no version to compare yet.
func authnLockoutConcurrentInsert(t *testing.T, f AuthnLockoutFactory) {
	ctx := context.Background()
	s := f(t)
	for round := range pairRounds {
		subject := "lockout-first-" + strconv.Itoa(round)
		swapped := make([]bool, concurrentRacers)
		errs := race(
			func() { _, _ = s.Get(ctx, "lockout-first-warmup") },
			everyRacer(func(i int) error {
				rec := lockoutContractRecord()
				rec.Subject, rec.FailedCount = subject, i+1
				var err error
				swapped[i], err = s.CompareAndSwap(ctx, 0, rec)
				return err
			})...,
		)
		if err := errors.Join(errs...); err != nil {
			t.Fatalf("first failures at once: %v", err)
		}
		winner := slices.Index(swapped, true)
		if winner < 0 || slices.Contains(swapped[winner+1:], true) {
			t.Fatalf("inserts applied: %v, want exactly one", swapped)
		}
		got, err := s.Get(ctx, subject)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.Version != 1 || got.FailedCount != winner+1 {
			t.Fatalf("stored record %+v, want version 1 with the winner's count %d", got, winner+1)
		}
	}
}

// --- shared signals --------------------------------------------------------------

// ssfAckRacingReschedule acknowledges events while a failed push puts them
// back: an acknowledged event must not be queued again.
func ssfAckRacingReschedule(t *testing.T, b SSFBackend) {
	t.Helper()
	ctx := context.Background()
	for round := range pairRounds {
		jti := func(i int) string { return roundID("ack", round, i) }
		for i := range concurrentRacers {
			enqueueSSF(t, b, ssfEvent(jti(i), "stream-ack", store.SSFEventKindEvent, store.SSFDeliveryPush))
		}
		raceWithDelete(t,
			func() { _, _, _ = b.Events.Pending(ctx, "ssf-race-warmup", 1) },
			func(i int) error { return b.Events.Reschedule(ctx, jti(i), Reference, 1) },
			func(i int) error { return b.Events.Ack(ctx, "stream-ack", []string{jti(i)}) },
			func(i int) error { return b.Events.Reschedule(ctx, jti(i), Reference, 2) },
		)
	}
}

func ssfUpdateRacingDelete(t *testing.T, b SSFBackend) {
	t.Helper()
	ctx := context.Background()
	raceStreamDelete(t, b, func(_, next *store.SSFStream, notice *store.SSFEvent) error {
		return b.Streams.Update(ctx, next, notice)
	})
}

func ssfCASRacingDelete(t *testing.T, b SSFBackend) {
	t.Helper()
	ctx := context.Background()
	cas := requireCapability[store.SSFStreamStoreCAS](t, b.Streams)
	raceStreamDelete(t, b, func(previous, next *store.SSFStream, notice *store.SSFEvent) error {
		return cas.CompareAndSwap(ctx, previous, next, notice)
	})
}

// raceStreamDelete changes streams while they are deleted: neither the stream
// nor the notice of its change may be left behind.
func raceStreamDelete(t *testing.T, b SSFBackend, write func(previous, next *store.SSFStream, notice *store.SSFEvent) error) {
	t.Helper()
	ctx := context.Background()
	for round := range pairRounds {
		id := func(i int) string { return roundID("stream-delete", round, i) }
		held := make([]*store.SSFStream, concurrentRacers)
		for i := range held {
			if err := b.Streams.Create(ctx, ssfStream(id(i), "client-"+id(i), store.SSFStreamEnabled)); err != nil {
				t.Fatalf("Create: %v", err)
			}
			var err error
			if held[i], err = b.Streams.Get(ctx, id(i)); err != nil {
				t.Fatalf("Get: %v", err)
			}
		}
		raceWithDelete(t,
			func() { _, _ = b.Streams.Get(ctx, "ssf-race-warmup") },
			func(i int) error {
				next := *held[i]
				next.Description = "changed"
				next.UpdatedAt = next.UpdatedAt.Add(time.Second)
				return write(held[i], &next, ssfEvent("notice-"+id(i), id(i), store.SSFEventKindStreamUpdated, store.SSFDeliveryPush))
			},
			func(i int) error { return b.Streams.Delete(ctx, id(i)) },
			func(i int) error { _, err := b.Streams.Get(ctx, id(i)); return err },
		)
		for i := range held {
			if err := b.Events.Reschedule(ctx, "notice-"+id(i), Reference, 1); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("notice of deleted stream %s: want ErrNotFound, got %v", id(i), err)
			}
		}
	}
}

// --- identifiers an expired record still holds -------------------------------------

// takeoverRounds is higher than pairRounds: an engine that answers a deadlock
// in place of the collision does so in about one round of three.
const takeoverRounds = 20

// deviceCodeConcurrentExpiredUserCode hands out one user_code from several
// callers while an expired record still holds it.
func deviceCodeConcurrentExpiredUserCode(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	for round := range takeoverRounds {
		userCode := "AAAA-07" + strconv.Itoa(10+round)
		expired := newDeviceCode(b.Now().Add(-2*time.Hour), roundID("dc-expired", round, 0), userCode)
		if err := dc.Save(ctx, expired); err != nil {
			t.Fatalf("Save the expired record: %v", err)
		}
		errs := race(
			func() { _, _ = dc.FindByUserCode(ctx, "AAAA-0799") },
			everyRacer(func(i int) error {
				return dc.Save(ctx, newDeviceCode(b.Now(), roundID("dc-takeover", round, i), userCode))
			})...,
		)
		assertOneWinner(t, "DeviceCodes().Save over an expired user_code", errs)
		assertLosersHear(t, "DeviceCodes().Save over an expired user_code", errs, store.ErrAlreadyExists)
	}
}

func cibaConcurrentExpiredID(t *testing.T, f Factory) {
	b := f(t)
	requests := requireCIBA(t, b.Store)
	ctx := context.Background()
	for round := range takeoverRounds {
		id := "ciba-takeover-" + strconv.Itoa(round)
		if err := requests.Save(ctx, newCIBARequest(b.Now().Add(-2*time.Hour), id)); err != nil {
			t.Fatalf("Save the expired record: %v", err)
		}
		errs := race(
			func() { _, _ = requests.FindByAuthReqID(ctx, id+"-warmup") },
			everyRacer(func(int) error { return requests.Save(ctx, newCIBARequest(b.Now(), id)) })...,
		)
		assertOneWinner(t, "CIBARequests().Save over an expired ID", errs)
		assertLosersHear(t, "CIBARequests().Save over an expired ID", errs, store.ErrAlreadyExists)
	}
}
