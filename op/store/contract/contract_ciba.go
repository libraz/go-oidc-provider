package contract

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// This file holds the CIBARequestStore contract sub-tests (OpenID
// Connect CIBA Core 1.0). They pin the backchannel-authentication
// state machine — Save → approve / deny → poll → consume, plus the
// slow_down poll-violation counter — identically across every backend
// that hosts the substore.

// requireCIBA skips the current test when the backend does not provide
// a [store.CIBARequestStore]. Partial-coverage backends return nil
// here, and the harness treats the substore as out of scope rather
// than panicking.
func requireCIBA(t *testing.T, s store.Store) store.CIBARequestStore {
	t.Helper()
	return requireSubstore(t, s, s.CIBARequests(), "CIBARequests()")
}

func newCIBARequest(now time.Time, id string) *store.CIBARequest {
	return &store.CIBARequest{
		ID:             id,
		ClientID:       "client",
		Subject:        "sub",
		Scope:          []string{"openid"},
		ACRValues:      []string{"urn:mace:incommon:iap:silver"},
		BindingMessage: "W4SCT",
		Interval:       5 * time.Second,
		Status:         store.CIBARequestStatusPending,
		IssuedAt:       now,
		ExpiresAt:      now.Add(time.Hour),
	}
}

//nolint:gochecknoglobals // sub-test table; declared once so [Run] can iterate.
var cibaRequestCases = []subtest{
	{"SaveFind", cibaSaveFind},
	{"SaveDoesNotMutateInput", cibaSaveDoesNotMutateInput},
	{"ApproveConsumeOnce", cibaApproveConsumeOnce},
	{"ApproveRejectsSubjectMismatch", cibaApproveRejectsSubjectMismatch},
	{"ApproveSubjectMatchesVerbatim", cibaApproveSubjectVerbatim},
	{"ApprovePopulatesEmptySubject", cibaApprovePopulatesEmptySubject},
	{"ApproveConflictAfterDeny", cibaApproveConflictAfterDeny},
	{"ConsumeConflictWhenDenied", cibaConsumeConflictWhenDenied},
	{"RecordPollStampsTimestamp", cibaRecordPollStamps},
	{"RecordPollRepeatedIdenticalValuesIsANoOp", cibaRecordPollRepeatedNoOp},
	{"PollViolationsIncrement", cibaPollViolationsIncrement},
	{"ConcurrentPollViolationsRecordEveryIncrement", cibaConcurrentPollViolations},
	{"Expired", cibaExpired},
	{"ExpiredSaveReleasesID", cibaExpiredSaveReleasesID},
	{"ConcurrentSaveOverExpiredIDHasOneWinner", cibaConcurrentExpiredID},
	{"TransitionMissing", cibaTransitionMissing},
	{"ExpiredAtExpiresAt", cibaRequestExpiryBoundary},
	{"ExpiresAtRoundTrip", cibaExpiryRoundTrip},
}

func cibaSaveDoesNotMutateInput(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	rec := newCIBARequest(b.Now(), "ar-default-status")
	rec.Status = 0
	if err := cr.Save(ctx, rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if rec.Status != 0 {
		t.Fatalf("Save mutated input Status=%v, want zero", rec.Status)
	}
	got, err := cr.FindByAuthReqID(ctx, "ar-default-status")
	if err != nil {
		t.Fatalf("FindByAuthReqID: %v", err)
	}
	if got.Status != store.CIBARequestStatusPending {
		t.Fatalf("stored Status=%v want Pending", got.Status)
	}
}

func cibaSaveFind(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	if err := cr.Save(ctx, newCIBARequest(b.Now(), "ar-1")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := cr.FindByAuthReqID(ctx, "ar-1")
	if err != nil {
		t.Fatalf("FindByAuthReqID: %v", err)
	}
	if got.ID != "ar-1" || got.BindingMessage != "W4SCT" || got.Status != store.CIBARequestStatusPending {
		t.Fatalf("unexpected record: %+v", got)
	}
	if len(got.ACRValues) != 1 || got.ACRValues[0] != "urn:mace:incommon:iap:silver" {
		t.Fatalf("acr_values did not round-trip: %+v", got.ACRValues)
	}
	if _, err := cr.FindByAuthReqID(ctx, "absent"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindByAuthReqID missing: want ErrNotFound, got %v", err)
	}
}

func cibaApproveConsumeOnce(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	if err := cr.Save(ctx, newCIBARequest(b.Now(), "ar-ac")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := cr.Approve(ctx, "ar-ac", "sub", "urn:mace:incommon:iap:bronze", b.Now()); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	got, err := cr.FindByAuthReqID(ctx, "ar-ac")
	if err != nil {
		t.Fatalf("FindByAuthReqID after approve: %v", err)
	}
	if got.Status != store.CIBARequestStatusApproved || got.Subject != "sub" || got.ACR != "urn:mace:incommon:iap:bronze" {
		t.Fatalf("approve did not stamp record: %+v", got)
	}
	first, err := cr.Consume(ctx, "ar-ac")
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if first.Status != store.CIBARequestStatusConsumed || first.ID != "ar-ac" || first.ACR != "urn:mace:incommon:iap:bronze" {
		t.Fatalf("Consume returned unexpected record: %+v", first)
	}
	if _, err := cr.Consume(ctx, "ar-ac"); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("second Consume: want ErrAlreadyConsumed, got %v", err)
	}
}

func cibaApproveRejectsSubjectMismatch(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	rec := newCIBARequest(b.Now(), "ar-subject-mismatch")
	rec.Subject = "bound-subject"
	if err := cr.Save(ctx, rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := cr.Approve(ctx, rec.ID, "different-subject", "", b.Now()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("Approve subject mismatch = %v, want ErrConflict", err)
	}
	got, err := cr.FindByAuthReqID(ctx, rec.ID)
	if err != nil {
		t.Fatalf("Find after mismatched Approve: %v", err)
	}
	if got.Status != store.CIBARequestStatusPending || got.Subject != rec.Subject {
		t.Fatalf("mismatched Approve changed record: %+v", got)
	}
}

func cibaApprovePopulatesEmptySubject(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	rec := newCIBARequest(b.Now(), "ar-subject-empty")
	rec.Subject = ""
	if err := cr.Save(ctx, rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := cr.Approve(ctx, rec.ID, "resolved-subject", "", b.Now()); err != nil {
		t.Fatalf("Approve deferred subject: %v", err)
	}
	got, err := cr.FindByAuthReqID(ctx, rec.ID)
	if err != nil {
		t.Fatalf("Find after deferred Approve: %v", err)
	}
	if got.Status != store.CIBARequestStatusApproved || got.Subject != "resolved-subject" {
		t.Fatalf("deferred Approve did not populate subject: %+v", got)
	}
}

func cibaApproveConflictAfterDeny(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	if err := cr.Save(ctx, newCIBARequest(b.Now(), "ar-cf")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := cr.Deny(ctx, "ar-cf", "user_denied"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if err := cr.Approve(ctx, "ar-cf", "sub-1", "", b.Now()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("Approve after Deny: want ErrConflict, got %v", err)
	}
}

func cibaConsumeConflictWhenDenied(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	if err := cr.Save(ctx, newCIBARequest(b.Now(), "ar-dn")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := cr.Deny(ctx, "ar-dn", "auth_device_timeout"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if _, err := cr.Consume(ctx, "ar-dn"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("Consume denied: want ErrConflict, got %v", err)
	}
}

func cibaRecordPollStamps(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	if err := cr.Save(ctx, newCIBARequest(b.Now(), "ar-poll")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := cr.RecordPoll(ctx, "ar-poll", b.Now(), 10*time.Second); err != nil {
		t.Fatalf("RecordPoll: %v", err)
	}
	got, err := cr.FindByAuthReqID(ctx, "ar-poll")
	if err != nil {
		t.Fatalf("FindByAuthReqID: %v", err)
	}
	if got.LastPolledAt == nil {
		t.Fatal("RecordPoll did not stamp LastPolledAt")
	}
	if got.Interval != 10*time.Second {
		t.Fatalf("RecordPoll Interval=%v want 10s", got.Interval)
	}
	if err := cr.RecordPoll(ctx, "ar-poll", b.Now().Add(time.Second), time.Second); err != nil {
		t.Fatalf("RecordPoll lower interval: %v", err)
	}
	got, err = cr.FindByAuthReqID(ctx, "ar-poll")
	if err != nil {
		t.Fatalf("FindByAuthReqID after lower interval: %v", err)
	}
	if got.Interval != 10*time.Second {
		t.Fatalf("RecordPoll lower interval changed Interval=%v want 10s", got.Interval)
	}
	if err := cr.RecordPoll(ctx, "absent", b.Now(), 10*time.Second); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RecordPoll missing: want ErrNotFound, got %v", err)
	}
}

// cibaRecordPollRepeatedNoOp pins that recording the identical (when,
// nextInterval) pair a second time still reports success. A backend whose
// UPDATE counts only changed rows (MySQL without CLIENT_FOUND_ROWS) sees
// zero rows affected on the repeat even though the row exists and
// matches; RecordPoll must resolve that ambiguity by re-checking the
// record rather than surfacing it as [store.ErrNotFound].
func cibaRecordPollRepeatedNoOp(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	if err := cr.Save(ctx, newCIBARequest(b.Now(), "ar-poll-repeat")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	when := b.Now()
	if err := cr.RecordPoll(ctx, "ar-poll-repeat", when, 10*time.Second); err != nil {
		t.Fatalf("first RecordPoll: %v", err)
	}
	if err := cr.RecordPoll(ctx, "ar-poll-repeat", when, 10*time.Second); err != nil {
		t.Fatalf("repeated identical RecordPoll: %v", err)
	}
	got, err := cr.FindByAuthReqID(ctx, "ar-poll-repeat")
	if err != nil {
		t.Fatalf("FindByAuthReqID: %v", err)
	}
	if got.LastPolledAt == nil {
		t.Fatal("repeated RecordPoll lost LastPolledAt")
	}
	if got.Interval != 10*time.Second {
		t.Fatalf("repeated RecordPoll Interval=%v want 10s", got.Interval)
	}
}

func cibaPollViolationsIncrement(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	if err := cr.Save(ctx, newCIBARequest(b.Now(), "ar-viol")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	for want := uint8(1); want <= 2; want++ {
		got, err := cr.IncrementPollViolation(ctx, "ar-viol")
		if err != nil {
			t.Fatalf("IncrementPollViolation: %v", err)
		}
		if got != want {
			t.Fatalf("violation count: want %d, got %d", want, got)
		}
	}
	if _, err := cr.IncrementPollViolation(ctx, "absent"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("IncrementPollViolation missing: want ErrNotFound, got %v", err)
	}
}

// cibaConcurrentPollViolations pins the poll-violation counter under
// the traffic it is meant to catch: a client that ignores the backoff
// polls concurrently, so every violation MUST be recorded. A backend
// that reads the counter, increments it in application code and writes
// the record back collapses a burst into one violation, and the lockout
// the counter arms never triggers.
func cibaConcurrentPollViolations(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	const id = "ar-concurrent"
	if err := cr.Save(ctx, newCIBARequest(b.Now(), id)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	seen := make([]uint8, concurrentRacers)
	errs := race(
		func() { _, _ = cr.FindByAuthReqID(ctx, id+"-warmup") },
		everyRacer(func(i int) error {
			var err error
			seen[i], err = cr.IncrementPollViolation(ctx, id)
			return err
		})...,
	)

	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent IncrementPollViolation %d: %v", i, err)
		}
	}
	assertCounterRange(t, "IncrementPollViolation", seen, concurrentRacers)

	got, err := cr.FindByAuthReqID(ctx, id)
	if err != nil {
		t.Fatalf("FindByAuthReqID: %v", err)
	}
	if got.PollViolations != concurrentRacers {
		t.Errorf("PollViolations = %d after %d concurrent violations, want %d",
			got.PollViolations, concurrentRacers, concurrentRacers)
	}
}

func cibaExpired(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	rec := newCIBARequest(b.Now(), "ar-exp")
	rec.ExpiresAt = b.Now().Add(-time.Hour)
	if err := cr.Save(ctx, rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := cr.FindByAuthReqID(ctx, "ar-exp"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindByAuthReqID expired: want ErrNotFound, got %v", err)
	}
	if err := cr.Approve(ctx, "ar-exp", "sub-1", "", b.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Approve expired: want ErrNotFound, got %v", err)
	}
	if _, err := cr.Consume(ctx, "ar-exp"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Consume expired: want ErrNotFound, got %v", err)
	}
	if err := cr.RecordPoll(ctx, "ar-exp", b.Now(), 10*time.Second); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RecordPoll expired: want ErrNotFound, got %v", err)
	}
	if _, err := cr.IncrementPollViolation(ctx, "ar-exp"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("IncrementPollViolation expired: want ErrNotFound, got %v", err)
	}
}

func cibaExpiredSaveReleasesID(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	expired := newCIBARequest(b.Now(), "ar-exp-reuse")
	expired.ExpiresAt = b.Now().Add(-time.Hour)
	if err := cr.Save(ctx, expired); err != nil {
		t.Fatalf("Save expired: %v", err)
	}
	fresh := newCIBARequest(b.Now(), "ar-exp-reuse")
	if err := cr.Save(ctx, fresh); err != nil {
		t.Fatalf("Save fresh with expired ID: %v", err)
	}
	got, err := cr.FindByAuthReqID(ctx, "ar-exp-reuse")
	if err != nil {
		t.Fatalf("FindByAuthReqID fresh: %v", err)
	}
	if got.Status != store.CIBARequestStatusPending {
		t.Fatalf("fresh record status=%v want Pending", got.Status)
	}
}

func cibaTransitionMissing(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	if err := cr.Approve(ctx, "absent", "sub-1", "", b.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Approve missing: want ErrNotFound, got %v", err)
	}
	if err := cr.Deny(ctx, "absent", "user_denied"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Deny missing: want ErrNotFound, got %v", err)
	}
	if _, err := cr.Consume(ctx, "absent"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Consume missing: want ErrNotFound, got %v", err)
	}
}
