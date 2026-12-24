package contract

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// RecoveryFactory builds a fresh standalone [store.RecoveryStore] for a
// single contract sub-test. Recovery batches are intentionally separate
// from [Backend] because they are supplied directly to the recovery-code
// step rather than through the aggregate [store.Store].
type RecoveryFactory func(t *testing.T) store.RecoveryStore

//nolint:gochecknoglobals // sub-test table; declared once so the Run* entry point and the coverage check can iterate.
var recoveryCases = []factorCase[store.RecoveryStore]{
	{"Missing", recoveryMissing},
	{"PutGetRoundTrip", recoveryRoundTrip},
	{"PutReplacesBatchWholesale", recoveryPutReplaces},
	{"ConsumeMarksOneSlot", recoveryConsumeMarksSlot},
	{"ConsumeStampsAnUnstampedSlot", recoveryConsumeStampsUnstamped},
	{"ConsumeTwiceRejected", recoveryConsumeTwice},
	{"ConsumeSupersededHashRejected", recoveryConsumeSupersededHash},
	{"ConsumeMissingBatch", recoveryConsumeMissing},
	{"DeleteRemovesBatch", recoveryDelete},
	{"DeleteMissing", recoveryDeleteMissing},
	{"SubjectMatchesVerbatim", recoverySubjectVerbatim},
	{"DefensiveCopies", recoveryDefensiveCopies},
	{"ConcurrentConsumeHasOneWinner", recoveryConcurrentConsume},
	{"ConcurrentConsumeKeepsEverySlot", recoveryConcurrentSlots},
	{"ConsumeRacingPutLeavesTheNewBatchWhole", recoveryConsumeRacingPut},
	{"ConcurrentPutStoresOneBatch", recoveryConcurrentPut},
}

// RunRecoveryCodes exercises the single-use slot guarantees of
// [store.RecoveryStore], including the hash-match precondition that makes
// regenerating a batch revoke the codes it replaced. Adapter authors
// should call it from their black-box test suite.
func RunRecoveryCodes(t *testing.T, f RecoveryFactory) {
	t.Helper()
	for _, tc := range recoveryCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.run(t, f(t))
		})
	}
}

func recoveryMissing(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	if _, err := s.Get(context.Background(), "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Get(missing) error = %v, want ErrNotFound", err)
	}
}

func recoveryRoundTrip(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	want := recoveryContractBatch()
	want.Codes[2].ConsumedAt = Reference.Add(-time.Hour)
	if err := s.Put(ctx, want); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := s.Get(ctx, want.Subject)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	assertRecoveryEqual(t, got, want)
}

func recoveryPutReplaces(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	first := recoveryContractBatch()
	first.Codes[0].ConsumedAt = Reference
	if err := s.Put(ctx, first); err != nil {
		t.Fatalf("Put first: %v", err)
	}

	// Regenerating mints a whole new batch; the previous slot list must
	// not survive underneath it.
	second := &store.RecoveryBatch{
		Subject:     first.Subject,
		GeneratedAt: Reference.Add(time.Hour),
		Codes: []store.RecoveryCode{
			{Hash: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$bmV3MA"},
			{Hash: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$bmV3MQ"},
		},
	}
	if err := s.Put(ctx, second); err != nil {
		t.Fatalf("Put second: %v", err)
	}

	got, err := s.Get(ctx, first.Subject)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	assertRecoveryEqual(t, got, second)
}

func recoveryConsumeMarksSlot(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	seed := recoveryContractBatch()
	if err := s.Put(ctx, seed); err != nil {
		t.Fatalf("Put: %v", err)
	}
	presented, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get seed: %v", err)
	}

	presented.Codes[1].ConsumedAt = Reference
	if err := s.Consume(ctx, presented, 1); err != nil {
		t.Fatalf("Consume: %v", err)
	}

	got, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get after consume: %v", err)
	}
	if !got.Codes[1].ConsumedAt.Equal(Reference) {
		t.Fatalf("consumed slot ConsumedAt = %v, want %v", got.Codes[1].ConsumedAt, Reference)
	}
	for i, code := range got.Codes {
		if i == 1 {
			continue
		}
		if !code.ConsumedAt.IsZero() {
			t.Fatalf("slot %d ConsumedAt = %v, want zero", i, code.ConsumedAt)
		}
		if code.Hash != seed.Codes[i].Hash {
			t.Fatalf("slot %d Hash = %q, want %q", i, code.Hash, seed.Codes[i].Hash)
		}
	}
}

// recoveryConsumeStampsUnstamped pins the post-condition declared on
// [store.RecoveryStore.Consume]: marking the slot is the
// implementation's job, so a nil return leaves a non-zero ConsumedAt
// whether or not the caller presented one.
//
// Every other Consume case presents a stamped slot, which is what a
// backend that copies the presented value through needs in order to
// look correct. Presenting a zero is the case that separates them: a
// backend whose write is "set ConsumedAt to what the caller passed"
// then writes the value its own predicate requires the slot to already
// hold, reports success, and leaves a single-use code redeemable for
// everyone who reads it afterwards. The second redemption below is what
// the holder of that code would actually do.
func recoveryConsumeStampsUnstamped(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	seed := recoveryContractBatch()
	if err := s.Put(ctx, seed); err != nil {
		t.Fatalf("Put: %v", err)
	}
	presented, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get seed: %v", err)
	}
	if !presented.Codes[0].ConsumedAt.IsZero() {
		t.Fatalf("seeded slot is already stamped: %v", presented.Codes[0].ConsumedAt)
	}

	// Presented exactly as read: the caller stamps nothing.
	if err := s.Consume(ctx, presented, 0); err != nil {
		t.Fatalf("Consume of an unstamped slot: %v", err)
	}

	got, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get after consume: %v", err)
	}
	if got.Codes[0].ConsumedAt.IsZero() {
		t.Fatalf(
			"Consume returned nil but the stored slot is still unconsumed; " +
				"the code stays redeemable for every later holder",
		)
	}

	// The slot has to be spent for the next caller, not merely stamped.
	replay, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get for replay: %v", err)
	}
	replay.Codes[0].ConsumedAt = time.Time{}
	if err := s.Consume(ctx, replay, 0); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("second Consume of the same slot: want ErrAlreadyConsumed, got %v", err)
	}
}

func recoveryConsumeTwice(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	seed := recoveryContractBatch()
	if err := s.Put(ctx, seed); err != nil {
		t.Fatalf("Put: %v", err)
	}
	presented, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get seed: %v", err)
	}
	presented.Codes[0].ConsumedAt = Reference
	if err := s.Consume(ctx, presented, 0); err != nil {
		t.Fatalf("Consume first: %v", err)
	}

	replay, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get before replay: %v", err)
	}
	replay.Codes[0].ConsumedAt = Reference.Add(time.Minute)
	if err := s.Consume(ctx, replay, 0); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("Consume replay error = %v, want ErrAlreadyConsumed", err)
	}

	got, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get after replay: %v", err)
	}
	if !got.Codes[0].ConsumedAt.Equal(Reference) {
		t.Fatalf("ConsumedAt = %v, want the first redemption at %v", got.Codes[0].ConsumedAt, Reference)
	}
}

func recoveryConsumeSupersededHash(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	seed := recoveryContractBatch()
	if err := s.Put(ctx, seed); err != nil {
		t.Fatalf("Put: %v", err)
	}
	// The user reads a code, then regenerates the batch — the very act
	// that is supposed to revoke the codes they read.
	presented, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get seed: %v", err)
	}

	regenerated := recoveryContractBatch()
	for i := range regenerated.Codes {
		regenerated.Codes[i].Hash = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$cmVnZW4" + string(rune('A'+i))
	}
	regenerated.GeneratedAt = Reference.Add(time.Hour)
	if err := s.Put(ctx, regenerated); err != nil {
		t.Fatalf("Put regenerated: %v", err)
	}

	presented.Codes[0].ConsumedAt = Reference
	if err := s.Consume(ctx, presented, 0); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("Consume superseded hash error = %v, want ErrAlreadyConsumed", err)
	}

	got, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get after rejected consume: %v", err)
	}
	if !got.Codes[0].ConsumedAt.IsZero() {
		t.Fatal("a superseded code burned a slot of the regenerated batch")
	}
	if got.Codes[0].Hash != regenerated.Codes[0].Hash {
		t.Fatalf("Hash = %q, want the regenerated %q", got.Codes[0].Hash, regenerated.Codes[0].Hash)
	}
}

func recoveryConsumeMissing(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	batch := recoveryContractBatch()
	batch.Subject = "missing"
	if err := s.Consume(context.Background(), batch, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Consume(missing) error = %v, want ErrNotFound", err)
	}
}

func recoveryDelete(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	seed := recoveryContractBatch()
	if err := s.Put(ctx, seed); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := s.Delete(ctx, seed.Subject); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get(ctx, seed.Subject); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Get after delete error = %v, want ErrNotFound", err)
	}
}

func recoveryDeleteMissing(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	if err := s.Delete(context.Background(), "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Delete(missing) error = %v, want ErrNotFound", err)
	}
}

func recoveryDefensiveCopies(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	seed := recoveryContractBatch()
	if err := s.Put(ctx, seed); err != nil {
		t.Fatalf("Put: %v", err)
	}
	seed.Codes[0].Hash = "mutated-after-put"

	first, err := s.Get(ctx, "alice")
	if err != nil {
		t.Fatalf("first Get: %v", err)
	}
	if first.Codes[0].Hash != recoveryContractBatch().Codes[0].Hash {
		t.Fatalf("input mutation leaked: Hash = %q", first.Codes[0].Hash)
	}

	first.Codes[0].Hash = "mutated-after-get"
	second, err := s.Get(ctx, "alice")
	if err != nil {
		t.Fatalf("second Get: %v", err)
	}
	if second.Codes[0].Hash != recoveryContractBatch().Codes[0].Hash {
		t.Fatalf("result mutation leaked: Hash = %q", second.Codes[0].Hash)
	}
}

// recoveryConcurrentConsume implements the "ConcurrentConsumeHasOneWinner"
// case: two goroutines racing to consume the same recovery code slot
// must leave exactly one winner, never both succeeding.
//
// Tracks: CVE-2026-48505 — a recovery code was consumable concurrently,
// letting two redemptions of the same single-use code both succeed and
// defeating the code's role as an MFA factor.
//
// Also tracks: CVE-2026-82761 — the same check-then-use race on a
// single-use emailed sign-in link.
func recoveryConcurrentConsume(t *testing.T, s store.RecoveryStore) {
	t.Helper()
	ctx := context.Background()
	seed := recoveryContractBatch()
	if err := s.Put(ctx, seed); err != nil {
		t.Fatalf("Put: %v", err)
	}
	current, err := s.Get(ctx, seed.Subject)
	if err != nil {
		t.Fatalf("Get seed: %v", err)
	}

	attempts := make([]func() error, 0, 2)
	for i := range 2 {
		presented := cloneContractBatch(current)
		presented.Codes[0].ConsumedAt = Reference.Add(time.Duration(i) * time.Minute)
		attempts = append(attempts, func() error { return s.Consume(ctx, presented, 0) })
	}
	errs := race(func() { _, _ = s.Get(ctx, "recovery-race-warmup") }, attempts...)

	winners := 0
	for _, err := range errs {
		switch {
		case err == nil:
			winners++
		case errors.Is(err, store.ErrAlreadyConsumed):
		default:
			t.Fatalf("Consume concurrent: %v", err)
		}
	}
	if winners != 1 {
		t.Fatalf("successful concurrent redemptions = %d, want 1", winners)
	}
}

func recoveryContractBatch() *store.RecoveryBatch {
	return &store.RecoveryBatch{
		Subject:     "alice",
		GeneratedAt: Reference.Add(-24 * time.Hour),
		Codes: []store.RecoveryCode{
			{Hash: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$Y29kZTA"},
			{Hash: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$Y29kZTE"},
			{Hash: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$Y29kZTI"},
		},
	}
}

func cloneContractBatch(b *store.RecoveryBatch) *store.RecoveryBatch {
	out := *b
	out.Codes = append([]store.RecoveryCode(nil), b.Codes...)
	return &out
}

func assertRecoveryEqual(t *testing.T, got, want *store.RecoveryBatch) {
	t.Helper()
	if got.Subject != want.Subject {
		t.Fatalf("Subject = %q, want %q", got.Subject, want.Subject)
	}
	if !got.GeneratedAt.Equal(want.GeneratedAt) {
		t.Fatalf("GeneratedAt = %v, want %v", got.GeneratedAt, want.GeneratedAt)
	}
	if len(got.Codes) != len(want.Codes) {
		t.Fatalf("len(Codes) = %d, want %d", len(got.Codes), len(want.Codes))
	}
	for i := range want.Codes {
		if got.Codes[i].Hash != want.Codes[i].Hash {
			t.Fatalf("Codes[%d].Hash = %q, want %q", i, got.Codes[i].Hash, want.Codes[i].Hash)
		}
		if !got.Codes[i].ConsumedAt.Equal(want.Codes[i].ConsumedAt) {
			t.Fatalf("Codes[%d].ConsumedAt = %v, want %v", i, got.Codes[i].ConsumedAt, want.Codes[i].ConsumedAt)
		}
	}
}
