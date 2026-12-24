package contract

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// This file holds the DeviceCodeStore contract sub-tests (RFC 8628).
// They pin the device-authorization state machine — Save → approve /
// deny → poll → consume, plus the brute-force and slow_down counters —
// identically across every backend that hosts the substore.

// requireDeviceCodes skips the current test when the backend does not
// provide a [store.DeviceCodeStore]. Partial-coverage backends (e.g. a
// volatile cache that hosts only Sessions) return nil here, and the
// harness treats the substore as out of scope rather than panicking.
func requireDeviceCodes(t *testing.T, s store.Store) store.DeviceCodeStore {
	t.Helper()
	return requireSubstore(t, s, s.DeviceCodes(), "DeviceCodes()")
}

func newDeviceCode(now time.Time, id, userCode string) *store.DeviceCode {
	return &store.DeviceCode{
		ID:        id,
		ClientID:  "client",
		UserCode:  userCode,
		Scope:     []string{"openid"},
		Interval:  5 * time.Second,
		Status:    store.DeviceCodeStatusPending,
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Hour),
	}
}

//nolint:gochecknoglobals // sub-test table; declared once so [Run] can iterate.
var deviceCodeCases = []subtest{
	{"SaveFind", deviceCodeSaveFind},
	{"SaveDoesNotMutateInput", deviceCodeSaveDoesNotMutateInput},
	{"FindByUserCodeHidesDeviceCode", deviceCodeFindByUserCode},
	{"UserCodeMatchesVerbatim", deviceCodeUserCodeVerbatim},
	{"UserCodeWritesMatchVerbatim", deviceCodeUserCodeWritesVerbatim},
	{"UserCodeApprovalPath", deviceCodeUserCodeApprovalPath},
	{"ApproveConsumeOnce", deviceCodeApproveConsumeOnce},
	{"ApproveConflictAfterDeny", deviceCodeApproveConflictAfterDeny},
	{"ConsumeConflictWhenDenied", deviceCodeConsumeConflictWhenDenied},
	{"RevokeLifecycle", deviceCodeRevokeLifecycle},
	{"RecordPollEscalatesInterval", deviceCodeRecordPollEscalates},
	{"StrikesIncrement", deviceCodeStrikesIncrement},
	{"PollViolationsIncrement", deviceCodePollViolationsIncrement},
	{"ConcurrentCountersRecordEveryIncrement", deviceCodeConcurrentCounters},
	{"ConcurrentUserCodeStrikesByUserCodeRecordEveryIncrement", deviceCodeConcurrentStrikesByUserCode},
	{"Expired", deviceCodeExpired},
	{"ExpiredSaveReleasesUserCode", deviceCodeExpiredSaveReleasesUserCode},
	{"DuplicateUserCode", deviceCodeDuplicateUserCode},
	{"ConcurrentSaveOverExpiredUserCodeHasOneWinner", deviceCodeConcurrentExpiredUserCode},
	{"TransitionMissing", deviceCodeTransitionMissing},
	{"ExpiredAtExpiresAt", deviceCodeExpiryBoundary},
	{"ExpiresAtRoundTrip", deviceCodeExpiryRoundTrip},
}

func deviceCodeSaveDoesNotMutateInput(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	rec := newDeviceCode(b.Now(), "dc-default-status", "AAAA-0101")
	rec.Status = 0
	if err := dc.Save(ctx, rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if rec.Status != 0 {
		t.Fatalf("Save mutated input Status=%v, want zero", rec.Status)
	}
	got, err := dc.FindByDeviceCode(ctx, "dc-default-status")
	if err != nil {
		t.Fatalf("FindByDeviceCode: %v", err)
	}
	if got.Status != store.DeviceCodeStatusPending {
		t.Fatalf("stored Status=%v want Pending", got.Status)
	}
}

func deviceCodeUserCodeApprovalPath(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-uc-approve", "AAAA-0099")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if strikes, err := dc.IncrementUserCodeStrikeByUserCode(ctx, "AAAA-0099"); err != nil || strikes != 1 {
		t.Fatalf("IncrementUserCodeStrikeByUserCode = %d, %v; want 1, nil", strikes, err)
	}
	if err := dc.ApproveByUserCode(ctx, "AAAA-0099", "sub-user-code", b.Now()); err != nil {
		t.Fatalf("ApproveByUserCode: %v", err)
	}
	got, err := dc.FindByDeviceCode(ctx, "dc-uc-approve")
	if err != nil {
		t.Fatalf("FindByDeviceCode after ApproveByUserCode: %v", err)
	}
	if got.Status != store.DeviceCodeStatusApproved || got.Subject != "sub-user-code" || got.UserCodeStrikes != 1 {
		t.Fatalf("unexpected record after user_code approval: %+v", got)
	}
	if err := dc.DenyByUserCode(ctx, "AAAA-0099", "late-deny"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("DenyByUserCode after approve: want ErrConflict, got %v", err)
	}
}

func deviceCodeSaveFind(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-1", "AAAA-0001")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := dc.FindByDeviceCode(ctx, "dc-1")
	if err != nil {
		t.Fatalf("FindByDeviceCode: %v", err)
	}
	if got.ID != "dc-1" || got.UserCode != "AAAA-0001" || got.Status != store.DeviceCodeStatusPending {
		t.Fatalf("unexpected record: %+v", got)
	}
}

func deviceCodeFindByUserCode(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-uc", "AAAA-0002")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := dc.FindByUserCode(ctx, "AAAA-0002")
	if err != nil {
		t.Fatalf("FindByUserCode: %v", err)
	}
	// The user_code lookup must never leak the wire device_code: a
	// malicious verification page could otherwise poll on the device's
	// behalf.
	if got.ID != "" {
		t.Fatalf("FindByUserCode leaked device_code: ID=%q", got.ID)
	}
	if got.UserCode != "AAAA-0002" {
		t.Fatalf("unexpected user_code: %q", got.UserCode)
	}
	if _, err := dc.FindByUserCode(ctx, "ZZZZ-9999"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindByUserCode missing: want ErrNotFound, got %v", err)
	}
}

// deviceCodeUserCodeVerbatim pins that the canonical user_code is compared
// byte for byte: a backend that folds case would let two spellings the
// caller did not canonicalise claim one record.
func deviceCodeUserCodeVerbatim(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	for id, code := range map[string]string{"dc-upper": "AAAA-000Z", "dc-lower": "aaaa-000z"} {
		if err := dc.Save(ctx, newDeviceCode(b.Now(), id, code)); err != nil {
			t.Fatalf("Save %s: %v", code, err)
		}
	}
	if _, err := dc.FindByUserCode(ctx, "AAAA-000Z "); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("FindByUserCode with a trailing space = %v, want ErrNotFound", err)
	}
	if err := dc.ApproveByUserCode(ctx, "aaaa-000z", "sub", b.Now()); err != nil {
		t.Fatalf("ApproveByUserCode: %v", err)
	}
	for id, want := range map[string]store.DeviceCodeStatus{
		"dc-upper": store.DeviceCodeStatusPending, "dc-lower": store.DeviceCodeStatusApproved,
	} {
		got, err := dc.FindByDeviceCode(ctx, id)
		if err != nil {
			t.Fatalf("FindByDeviceCode %s: %v", id, err)
		}
		if got.Status != want {
			t.Errorf("%s is %v after approving the other spelling, want %v", id, got.Status, want)
		}
	}
	if _, err := dc.FindByUserCode(ctx, "Aaaa-000Z"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindByUserCode of an unsaved spelling: want ErrNotFound, got %v", err)
	}
}

// deviceCodeUserCodeWritesVerbatim is the same for the writes: one under
// another spelling must neither succeed nor reach the stored record.
func deviceCodeUserCodeWritesVerbatim(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	writes := map[string]func(userCode string) error{
		"ApproveByUserCode": func(userCode string) error { return dc.ApproveByUserCode(ctx, userCode, "sub", b.Now()) },
		"DenyByUserCode":    func(userCode string) error { return dc.DenyByUserCode(ctx, userCode, "user_denied") },
		"IncrementUserCodeStrikeByUserCode": func(userCode string) error {
			_, err := dc.IncrementUserCodeStrikeByUserCode(ctx, userCode)
			return err
		},
	}
	if ac, ok := dc.(store.DeviceCodeStoreAuthContext); ok {
		writes["ApproveByUserCodeWithAuthContext"] = func(userCode string) error {
			return ac.ApproveByUserCodeWithAuthContext(ctx, userCode, "sub", "", nil, b.Now())
		}
	}
	for name, write := range writes {
		id, userCode := "dc-"+name, "code-"+strings.ToLower(name)
		if err := dc.Save(ctx, newDeviceCode(b.Now(), id, userCode)); err != nil {
			t.Fatalf("Save %s: %v", id, err)
		}
		assertOtherSpellingsMissing(t, name, userCode, write)
		got, err := recordOf(dc.FindByDeviceCode(ctx, id))
		if err != nil {
			t.Fatalf("FindByDeviceCode %s: %v", id, err)
		}
		if got.Status != store.DeviceCodeStatusPending || got.UserCodeStrikes != 0 {
			t.Errorf("%s under another spelling left status %v and %d strikes, want pending and none", name, got.Status, got.UserCodeStrikes)
		}
	}
}

func deviceCodeApproveConsumeOnce(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-ac", "AAAA-0003")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := dc.Approve(ctx, "dc-ac", "sub-1", b.Now()); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	got, err := dc.FindByDeviceCode(ctx, "dc-ac")
	if err != nil {
		t.Fatalf("FindByDeviceCode after approve: %v", err)
	}
	if got.Status != store.DeviceCodeStatusApproved || got.Subject != "sub-1" {
		t.Fatalf("approve did not stamp record: %+v", got)
	}
	first, err := dc.Consume(ctx, "dc-ac")
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if first.Status != store.DeviceCodeStatusConsumed || first.ID != "dc-ac" {
		t.Fatalf("Consume returned unexpected record: %+v", first)
	}
	if _, err := dc.Consume(ctx, "dc-ac"); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("second Consume: want ErrAlreadyConsumed, got %v", err)
	}
}

func deviceCodeApproveConflictAfterDeny(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-cf", "AAAA-0004")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := dc.Deny(ctx, "dc-cf", "user_denied"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if err := dc.Approve(ctx, "dc-cf", "sub-1", b.Now()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("Approve after Deny: want ErrConflict, got %v", err)
	}
}

func deviceCodeConsumeConflictWhenDenied(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-dn", "AAAA-0005")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := dc.Deny(ctx, "dc-dn", "user_denied"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if _, err := dc.Consume(ctx, "dc-dn"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("Consume denied: want ErrConflict, got %v", err)
	}
}

type deviceCodeRevokeCase struct {
	name       string
	id         string
	userCode   string
	status     store.DeviceCodeStatus
	wantStatus store.DeviceCodeStatus
	wantReason string
}

func deviceCodeRevokeLifecycle(t *testing.T, f Factory) {
	tests := []deviceCodeRevokeCase{
		{"pending", "dc-revoke-pending", "AAAA-0201", store.DeviceCodeStatusPending, store.DeviceCodeStatusDenied, "device_revoked"},
		{"approved", "dc-revoke-approved", "AAAA-0202", store.DeviceCodeStatusApproved, store.DeviceCodeStatusDenied, "device_revoked"},
		{"denied", "dc-revoke-denied", "AAAA-0203", store.DeviceCodeStatusDenied, store.DeviceCodeStatusDenied, "original_denial"},
		{"consumed", "dc-revoke-consumed", "AAAA-0204", store.DeviceCodeStatusConsumed, store.DeviceCodeStatusConsumed, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runDeviceCodeRevokeCase(t, f, tt)
		})
	}
}

func runDeviceCodeRevokeCase(t *testing.T, f Factory, tt deviceCodeRevokeCase) {
	t.Helper()
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), tt.id, tt.userCode)); err != nil {
		t.Fatalf("Save: %v", err)
	}
	arrangeDeviceCodeRevokeStatus(t, dc, ctx, b.Now(), tt)
	for attempt := 1; attempt <= 2; attempt++ {
		if err := dc.Revoke(ctx, tt.id, "device_revoked"); err != nil {
			t.Fatalf("Revoke attempt %d: %v", attempt, err)
		}
	}
	got, err := dc.FindByDeviceCode(ctx, tt.id)
	if err != nil {
		t.Fatalf("FindByDeviceCode: %v", err)
	}
	if got.Status != tt.wantStatus || got.DenyReason != tt.wantReason {
		t.Fatalf("record after Revoke = (status=%v, reason=%q), want (%v, %q)",
			got.Status, got.DenyReason, tt.wantStatus, tt.wantReason)
	}
}

func arrangeDeviceCodeRevokeStatus(
	t *testing.T,
	dc store.DeviceCodeStore,
	ctx context.Context,
	now time.Time,
	tt deviceCodeRevokeCase,
) {
	t.Helper()
	switch tt.status {
	case store.DeviceCodeStatusPending:
		// The record is already pending after Save.
	case store.DeviceCodeStatusApproved:
		if err := dc.Approve(ctx, tt.id, "sub-1", now); err != nil {
			t.Fatalf("Approve: %v", err)
		}
	case store.DeviceCodeStatusDenied:
		if err := dc.Deny(ctx, tt.id, "original_denial"); err != nil {
			t.Fatalf("Deny: %v", err)
		}
	case store.DeviceCodeStatusConsumed:
		if err := dc.Approve(ctx, tt.id, "sub-1", now); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		if _, err := dc.Consume(ctx, tt.id); err != nil {
			t.Fatalf("Consume: %v", err)
		}
	}
}

func deviceCodeRecordPollEscalates(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-poll", "AAAA-0006")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := dc.RecordPoll(ctx, "dc-poll", b.Now(), 10*time.Second); err != nil {
		t.Fatalf("RecordPoll escalate: %v", err)
	}
	got, err := dc.FindByDeviceCode(ctx, "dc-poll")
	if err != nil {
		t.Fatalf("FindByDeviceCode: %v", err)
	}
	if got.Interval != 10*time.Second {
		t.Fatalf("interval did not escalate: got %v", got.Interval)
	}
	if got.LastPolledAt == nil {
		t.Fatal("RecordPoll did not stamp LastPolledAt")
	}
	// A non-escalating poll must leave the elevated interval intact so a
	// device cannot re-arm the gate by passing a smaller value.
	if err := dc.RecordPoll(ctx, "dc-poll", b.Now(), 3*time.Second); err != nil {
		t.Fatalf("RecordPoll no-escalate: %v", err)
	}
	got, err = dc.FindByDeviceCode(ctx, "dc-poll")
	if err != nil {
		t.Fatalf("FindByDeviceCode: %v", err)
	}
	if got.Interval != 10*time.Second {
		t.Fatalf("interval regressed: got %v", got.Interval)
	}
}

func deviceCodeStrikesIncrement(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-strk", "AAAA-0007")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	for want := uint8(1); want <= 3; want++ {
		got, err := dc.IncrementUserCodeStrike(ctx, "dc-strk")
		if err != nil {
			t.Fatalf("IncrementUserCodeStrike: %v", err)
		}
		if got != want {
			t.Fatalf("strike count: want %d, got %d", want, got)
		}
	}
	if _, err := dc.IncrementUserCodeStrike(ctx, "absent"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("IncrementUserCodeStrike missing: want ErrNotFound, got %v", err)
	}
}

func deviceCodePollViolationsIncrement(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-viol", "AAAA-0008")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	for want := uint8(1); want <= 2; want++ {
		got, err := dc.IncrementPollViolation(ctx, "dc-viol")
		if err != nil {
			t.Fatalf("IncrementPollViolation: %v", err)
		}
		if got != want {
			t.Fatalf("violation count: want %d, got %d", want, got)
		}
	}
	if _, err := dc.IncrementPollViolation(ctx, "absent"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("IncrementPollViolation missing: want ErrNotFound, got %v", err)
	}
}

// deviceCodeConcurrentCounters pins the brute-force counters under the
// access pattern they exist for. A verification page under attack sees
// user_code guesses arrive in parallel, and a token endpoint sees a
// misbehaving device poll in parallel; every increment MUST be
// recorded, because the counters are what arm the lockout.
//
// A backend that reads the counter, increments it in application code
// and writes the record back collapses a burst of N increments into
// one, so the lockout never triggers against exactly the traffic it
// defends. Both counters are driven at once so an implementation that
// rewrites the whole record cannot pass by clobbering the other one.
func deviceCodeConcurrentCounters(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	const (
		id       = "dc-concurrent"
		userCode = "AAAA-0301"
	)
	if err := dc.Save(ctx, newDeviceCode(b.Now(), id, userCode)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	strikes := make([]uint8, concurrentRacers)
	violations := make([]uint8, concurrentRacers)
	errs := race(
		func() { _, _ = dc.FindByDeviceCode(ctx, id+"-warmup") },
		append(
			everyRacer(func(i int) error {
				var err error
				strikes[i], err = dc.IncrementUserCodeStrike(ctx, id)
				return err
			}),
			everyRacer(func(i int) error {
				var err error
				violations[i], err = dc.IncrementPollViolation(ctx, id)
				return err
			})...,
		)...,
	)

	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent increment %d: %v", i, err)
		}
	}
	// Every increment observes a value in range; the exact value a racer
	// sees is not pinned, since a backend that increments and re-reads
	// may legitimately report a later racer's total.
	assertCounterRange(t, "IncrementUserCodeStrike", strikes, concurrentRacers)
	assertCounterRange(t, "IncrementPollViolation", violations, concurrentRacers)

	got, err := dc.FindByDeviceCode(ctx, id)
	if err != nil {
		t.Fatalf("FindByDeviceCode: %v", err)
	}
	if got.UserCodeStrikes != concurrentRacers {
		t.Errorf("UserCodeStrikes = %d after %d concurrent strikes, want %d",
			got.UserCodeStrikes, concurrentRacers, concurrentRacers)
	}
	if got.PollViolations != concurrentRacers {
		t.Errorf("PollViolations = %d after %d concurrent violations, want %d",
			got.PollViolations, concurrentRacers, concurrentRacers)
	}
}

// deviceCodeConcurrentStrikesByUserCode is the user_code-keyed half of
// [deviceCodeConcurrentCounters]: a verification page that never sees
// the device_code strikes through
// [store.DeviceCodeStore.IncrementUserCodeStrikeByUserCode], and a burst
// of guesses against it MUST record every strike just the same.
func deviceCodeConcurrentStrikesByUserCode(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	const (
		id       = "dc-concurrent-usercode"
		userCode = "AAAA-0302"
	)
	if err := dc.Save(ctx, newDeviceCode(b.Now(), id, userCode)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	strikes := make([]uint8, concurrentRacers)
	errs := race(
		func() { _, _ = dc.FindByUserCode(ctx, "AAAA-0303") },
		everyRacer(func(i int) error {
			var err error
			strikes[i], err = dc.IncrementUserCodeStrikeByUserCode(ctx, userCode)
			return err
		})...,
	)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent IncrementUserCodeStrikeByUserCode %d: %v", i, err)
		}
	}
	assertCounterRange(t, "IncrementUserCodeStrikeByUserCode", strikes, concurrentRacers)

	got, err := dc.FindByDeviceCode(ctx, id)
	if err != nil {
		t.Fatalf("FindByDeviceCode: %v", err)
	}
	if got.UserCodeStrikes != concurrentRacers {
		t.Errorf("UserCodeStrikes = %d after %d concurrent strikes, want %d",
			got.UserCodeStrikes, concurrentRacers, concurrentRacers)
	}
}

// assertCounterRange checks that every value a concurrent increment
// reported names a real intermediate state of the counter.
func assertCounterRange(t *testing.T, op string, got []uint8, ceiling uint8) {
	t.Helper()
	for i, v := range got {
		if v < 1 || v > ceiling {
			t.Errorf("%s racer %d returned %d, want 1..%d", op, i, v, ceiling)
		}
	}
}

func deviceCodeExpired(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	rec := newDeviceCode(b.Now(), "dc-exp", "AAAA-0009")
	rec.ExpiresAt = b.Now().Add(-time.Hour)
	if err := dc.Save(ctx, rec); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := dc.FindByDeviceCode(ctx, "dc-exp"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindByDeviceCode expired: want ErrNotFound, got %v", err)
	}
	if _, err := dc.FindByUserCode(ctx, "AAAA-0009"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("FindByUserCode expired: want ErrNotFound, got %v", err)
	}
	if err := dc.Approve(ctx, "dc-exp", "sub-1", b.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Approve expired: want ErrNotFound, got %v", err)
	}
	if err := dc.Revoke(ctx, "dc-exp", "device_revoked"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Revoke expired: want ErrNotFound, got %v", err)
	}
	if _, err := dc.Consume(ctx, "dc-exp"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Consume expired: want ErrNotFound, got %v", err)
	}
	if err := dc.RecordPoll(ctx, "dc-exp", b.Now(), 5*time.Second); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RecordPoll expired: want ErrNotFound, got %v", err)
	}
	if _, err := dc.IncrementUserCodeStrike(ctx, "dc-exp"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("IncrementUserCodeStrike expired: want ErrNotFound, got %v", err)
	}
}

func deviceCodeExpiredSaveReleasesUserCode(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	expired := newDeviceCode(b.Now(), "dc-exp-old", "AAAA-0111")
	expired.ExpiresAt = b.Now().Add(-time.Hour)
	if err := dc.Save(ctx, expired); err != nil {
		t.Fatalf("Save expired: %v", err)
	}
	fresh := newDeviceCode(b.Now(), "dc-exp-new", "AAAA-0111")
	if err := dc.Save(ctx, fresh); err != nil {
		t.Fatalf("Save fresh with expired user_code: %v", err)
	}
	if _, err := dc.FindByDeviceCode(ctx, "dc-exp-old"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Find old expired: want ErrNotFound, got %v", err)
	}
	got, err := dc.FindByUserCode(ctx, "AAAA-0111")
	if err != nil {
		t.Fatalf("FindByUserCode fresh: %v", err)
	}
	if got.UserCode != "AAAA-0111" {
		t.Fatalf("fresh user_code mismatch: %+v", got)
	}
}

func deviceCodeDuplicateUserCode(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-u1", "AAAA-0010")); err != nil {
		t.Fatalf("Save first: %v", err)
	}
	err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-u2", "AAAA-0010"))
	if !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("duplicate user_code Save: want ErrAlreadyExists, got %v", err)
	}
}

func deviceCodeTransitionMissing(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Approve(ctx, "absent", "sub-1", b.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Approve missing: want ErrNotFound, got %v", err)
	}
	if err := dc.Deny(ctx, "absent", "user_denied"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Deny missing: want ErrNotFound, got %v", err)
	}
	if err := dc.Revoke(ctx, "absent", "device_revoked"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Revoke missing: want ErrNotFound, got %v", err)
	}
	if _, err := dc.Consume(ctx, "absent"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Consume missing: want ErrNotFound, got %v", err)
	}
}
