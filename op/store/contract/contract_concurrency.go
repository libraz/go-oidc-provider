package contract

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// This file holds the concurrency contract sub-tests. Every case here
// drives one operation from several goroutines at once and pins what the
// substore looks like afterwards.
//
// The sequential cases elsewhere in the harness already pin single-use
// and idempotency as a caller sees them one call at a time. What they
// cannot catch is a backend that implements those rules as "read the
// record, decide, write it back": every such implementation passes the
// sequential case and then, under the parallel traffic the rule exists
// for, hands two callers the same single-use record or lets the writer
// that read first overwrite the one that read last.
//
// The traffic modelled is not hypothetical. A stolen authorization code
// is redeemed against the legitimate client's redemption; a device polls
// while its user_code is being guessed; a logout cascade runs against a
// replay cascade on the same grant.

// concurrentRacers is the number of goroutines each case drives an
// operation from. It is large enough that a lost update is near-certain
// on a backend that has one, and small enough to stay well inside any
// connection pool the harness runs against.
const concurrentRacers = 8

//nolint:gochecknoglobals // sub-test table; declared once so [Run] can iterate.
var concurrencyCases = []subtest{
	{"AuthorizationCodeConsumeHasOneWinner", concurrentAuthCodeConsume},
	{"RefreshConsumeHasOneWinner", concurrentRefreshConsume},
	{"PushedAuthRequestConsumeHasOneWinner", concurrentPARConsume},
	{"DeviceCodeConsumeHasOneWinner", concurrentDeviceCodeConsume},
	{"CIBAConsumeHasOneWinner", concurrentCIBAConsume},
	{"RefreshRotationHasOneWinner", concurrentRefreshRotation},
	{"RefreshRotationRacingRevokeChainLeavesNoLiveDescendant", concurrentRefreshRotationRevokeChain},
	{"RevokeGrantKeepsTheWidestWindow", concurrentRevokeGrant},
	{"IATIncrementUsesHasOneWinner", concurrentIATSingleUse},
	{"IATIncrementUsesStopsAtTheCeiling", concurrentIATMultiUse},
	{"IATIncrementUsesAdmitsEveryUse", concurrentIATEveryUse},
	{"GrantAmendKeepsEveryWriterScope", concurrentGrantAmend},
	{"FirstGrantsOfOnePairMerge", concurrentFirstGrants},
	{"DeviceCodeApproveDenyHasOneWinner", concurrentDeviceCodeApproveDeny},
	{"DeviceCodeApproveDenyByUserCodeHasOneWinner", concurrentDeviceCodeApproveDenyByUserCode},
	{"DeviceCodeRevokeConsumeSettleOnOneTransition", concurrentDeviceCodeRevokeConsume},
	{"DeviceCodePollsNeverUndoConsume", concurrentDeviceCodePollConsume},
	{"CIBAPollsNeverUndoConsume", concurrentCIBAPollConsume},
	{"DeviceCodeSameUserCodeSaveHasOneWinner", concurrentDeviceCodeSameUserCodeSave},
	{"CIBAApproveDenyHasOneWinner", concurrentCIBAApproveDeny},
}

// race runs every attempt from its own goroutine and returns their
// errors in argument order. It is the only place the harness starts a
// goroutine, so every concurrent case shares one barrier discipline.
//
// Each goroutine runs warm and then waits at a barrier until every one
// of them has, so the attempts enter the store together. Letting them
// start where they may staggers the callers by however long the runtime
// took to schedule each one, which on a backend whose lost-update window
// is a single round trip closes the window before the second caller
// arrives — and the case then reports a non-atomic backend as correct.
//
// The warm-up matters as much as the barrier. A backend that dials
// lazily hands the first racer a pooled connection and makes the others
// wait on a handshake that costs more than the operation under test:
// measured against a container-hosted Redis, the first racer's read and
// write both completed before any other racer's read reached the server,
// so a deliberately non-atomic read-decide-write answered correctly.
//
// warm should issue one cheap read against the substore under test —
// enough to leave each goroutine's connection established and returned
// to the pool — and must not touch the record the attempts race for.
func race(warm func(), attempts ...func() error) []error {
	errs := make([]error, len(attempts))
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	ready.Add(len(attempts))
	done.Add(len(attempts))
	for i, attempt := range attempts {
		go func() {
			defer done.Done()
			warm()
			ready.Done()
			<-start
			errs[i] = attempt()
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()
	return errs
}

// everyRacer is [concurrentRacers] copies of attempt, each told its index,
// for the cases that drive one operation from every racer.
func everyRacer(attempt func(i int) error) []func() error {
	out := make([]func() error, concurrentRacers)
	for i := range out {
		out[i] = func() error { return attempt(i) }
	}
	return out
}

// assertExactlyOneWinsFromPending pins the closed-state-machine
// guarantee [store.DeviceCodeStore.Approve] and its siblings declare:
// racing the two transitions out of Pending leaves exactly one of them
// with a nil error and the other with [store.ErrConflict]. A
// read-decide-write implementation that passes the sequential cases can
// still hand both racers nil, which is the state this pins closed.
func assertExactlyOneWinsFromPending(t *testing.T, op string, first, second error) {
	t.Helper()
	switch {
	case first == nil && errors.Is(second, store.ErrConflict):
	case second == nil && errors.Is(first, store.ErrConflict):
	default:
		t.Fatalf("%s: want exactly one winner (nil) and the loser ErrConflict, got %v / %v", op, first, second)
	}
}

// assertWinners reports the indices of the attempts that succeeded,
// failing the test when the count is anything but want.
//
// More winners than want means the record was handed out beyond its
// ceiling. Fewer is just as wrong: the operation is one a legitimate
// client must be able to complete, and a backend that turned an extra
// caller away rejected a registration the operator paid for.
func assertWinners(t *testing.T, op string, errs []error, want int) []int {
	t.Helper()
	won := make([]int, 0, want)
	for i, err := range errs {
		if err == nil {
			won = append(won, i)
		}
	}
	if len(won) != want {
		t.Fatalf("%s: %d of %d concurrent attempts succeeded, want exactly %d (errors: %v)",
			op, len(won), len(errs), want, errs)
	}
	return won
}

// assertOneWinner reports the index of the single attempt that
// succeeded, failing the test when the count is anything but one.
//
// Two winners means the record was handed out twice. Zero means the
// backend turned every caller away, which is just as wrong: the
// operation is one a legitimate client must be able to complete.
func assertOneWinner(t *testing.T, op string, errs []error) int {
	t.Helper()
	return assertWinners(t, op, errs, 1)[0]
}

// assertOneConsumeWinner is [assertOneWinner] for a racing Consume, which
// also pins what every loser hears: [store.ErrAlreadyConsumed], the answer
// a sequential replay gets. A loser that reports anything else reaches the
// token endpoint as a server error, and the replay cascade that answer
// arms never runs for the request that lost the race.
func assertOneConsumeWinner(t *testing.T, op string, errs []error) {
	t.Helper()
	assertOneWinner(t, op, errs)
	for i, err := range errs {
		if err != nil && !errors.Is(err, store.ErrAlreadyConsumed) {
			t.Fatalf("%s: losing attempt %d: want ErrAlreadyConsumed, got %v", op, i, err)
		}
	}
}

// singleWinnerCases records which sub-test races each method of the
// concurrency surface. The map is keyed by the (interface, method) pair
// [singleWinnerSurface] produces, and the value is the path of the case
// under the table that runs it: a [Run] group name, or the Run* entry
// point of a substore [Run] does not reach. TestSingleWinnerCoverage
// fails on a surface method with no entry and on an entry naming a case
// no table holds.
//
//nolint:gochecknoglobals // coverage map checked against the interfaces; read-only.
var singleWinnerCases = map[methodRef]string{
	{iface: "AuthorizationCodeStore", method: "Consume"}:                              "Concurrency/AuthorizationCodeConsumeHasOneWinner",
	{iface: "RefreshTokenStore", method: "Consume"}:                                   "Concurrency/RefreshConsumeHasOneWinner",
	{iface: "RefreshTokenStore", method: "Save"}:                                      "Concurrency/RefreshRotationRacingRevokeChainLeavesNoLiveDescendant",
	{iface: "RefreshRetryResponseStore", method: "SaveRotationWithRetry"}:             "Concurrency/RefreshRotationHasOneWinner",
	{iface: "PushedAuthRequestStore", method: "Consume"}:                              "Concurrency/PushedAuthRequestConsumeHasOneWinner",
	{iface: "DeviceCodeStore", method: "Consume"}:                                     "Concurrency/DeviceCodeConsumeHasOneWinner",
	{iface: "DeviceCodeStore", method: "Save"}:                                        "Concurrency/DeviceCodeSameUserCodeSaveHasOneWinner",
	{iface: "CIBARequestStore", method: "Consume"}:                                    "Concurrency/CIBAConsumeHasOneWinner",
	{iface: "InitialAccessTokenStore", method: "IncrementUses"}:                       "Concurrency/IATIncrementUsesHasOneWinner",
	{iface: "GrantStore", method: "Save"}:                                             "Concurrency/GrantAmendKeepsEveryWriterScope",
	{iface: "GrantRevocationStore", method: "RevokeGrant"}:                            "Concurrency/RevokeGrantKeepsTheWidestWindow",
	{iface: "SessionStore", method: "Touch"}:                                          "SessionStore/TouchLeavesEveryOtherField",
	{iface: "ConsumedJTIStore", method: "Mark"}:                                       "ConsumedJTIStore/ConcurrentMarkHasOneWinner",
	{iface: "InteractionStoreCAS", method: "CompareAndSwap"}:                          "InteractionStore/ConcurrentCompareAndSwapHasOneWinner",
	{iface: "InteractionStoreCAS", method: "DeleteIfUnchanged"}:                       "InteractionStore/ConcurrentDeleteIfUnchangedHasOneWinner",
	{iface: "EmailOTPStore", method: "CompareAndSwap"}:                                "RunEmailOTPs/ConcurrentCompareAndSwapHasOneWinner",
	{iface: "EmailOTPStore", method: "Consume"}:                                       "RunEmailOTPs/ConcurrentConsumeHasOneWinner",
	{iface: "TOTPStore", method: "CompareAndSwap"}:                                    "RunTOTPs/ConcurrentCompareAndSwapHasOneWinner",
	{iface: "TOTPStore", method: "Accept"}:                                            "RunTOTPs/ConcurrentAcceptHasOneWinner",
	{iface: "AuthnLockoutStore", method: "CompareAndSwap"}:                            "RunAuthnLockouts/ConcurrentSameVersionHasOneWinner",
	{iface: "RecoveryStore", method: "Consume"}:                                       "RunRecoveryCodes/ConcurrentConsumeHasOneWinner",
	{iface: "PasskeyStore", method: "Put"}:                                            "RunPasskeys/ConcurrentCrossSubjectPutHasOneOwner",
	{iface: "PasskeyStore", method: "UpdateAssertion"}:                                "RunPasskeys/ConcurrentUpdateAssertionKeepsHighestSignCount",
	{iface: "DeviceCodeStore", method: "Approve"}:                                     "Concurrency/DeviceCodeApproveDenyHasOneWinner",
	{iface: "DeviceCodeStore", method: "Deny"}:                                        "Concurrency/DeviceCodeApproveDenyHasOneWinner",
	{iface: "DeviceCodeStore", method: "ApproveByUserCode"}:                           "Concurrency/DeviceCodeApproveDenyByUserCodeHasOneWinner",
	{iface: "DeviceCodeStore", method: "DenyByUserCode"}:                              "Concurrency/DeviceCodeApproveDenyByUserCodeHasOneWinner",
	{iface: "DeviceCodeStore", method: "Revoke"}:                                      "Concurrency/DeviceCodeRevokeConsumeSettleOnOneTransition",
	{iface: "DeviceCodeStore", method: "IncrementUserCodeStrike"}:                     "DeviceCodeStore/ConcurrentCountersRecordEveryIncrement",
	{iface: "DeviceCodeStore", method: "IncrementPollViolation"}:                      "DeviceCodeStore/ConcurrentCountersRecordEveryIncrement",
	{iface: "DeviceCodeStore", method: "IncrementUserCodeStrikeByUserCode"}:           "DeviceCodeStore/ConcurrentUserCodeStrikesByUserCodeRecordEveryIncrement",
	{iface: "DeviceCodeStoreAuthContext", method: "ApproveWithAuthContext"}:           "ApprovalAuthContext/ConcurrentApproveDenyHasOneWinner",
	{iface: "DeviceCodeStoreAuthContext", method: "ApproveByUserCodeWithAuthContext"}: "ApprovalAuthContext/ConcurrentApproveDenyHasOneWinner",
	{iface: "CIBARequestStoreAuthContext", method: "ApproveWithAuthContext"}:          "ApprovalAuthContext/ConcurrentApproveDenyHasOneWinner",
	{iface: "CIBARequestStore", method: "Approve"}:                                    "Concurrency/CIBAApproveDenyHasOneWinner",
	{iface: "CIBARequestStore", method: "Deny"}:                                       "Concurrency/CIBAApproveDenyHasOneWinner",
	{iface: "CIBARequestStore", method: "IncrementPollViolation"}:                     "CIBARequestStore/ConcurrentPollViolationsRecordEveryIncrement",
	{iface: "SSFEventStore", method: "ClaimDue"}:                                      "RunSSF/ClaimDueHasOneWinner",
	{iface: "SSFEventStore", method: "Enqueue"}:                                       "RunSSF/EnqueueRacingVerificationsKeepOne",
	{iface: "SSFStreamStore", method: "Create"}:                                       "RunSSF/StreamCreateRacingClientHasOneWinner",
	{iface: "SSFStreamStore", method: "Update"}:                                       "RunSSF/UpdateRacingNoticesKeepOne",
	{iface: "SSFStreamStoreCAS", method: "CompareAndSwap"}:                            "RunSSF/ConcurrentCompareAndSwapHasOneWinner",
	{iface: "ClientRegistryCAS", method: "CompareAndSwapClient"}:                      "ClientRegistryCAS/ConcurrentCompareAndSwapHasOneWinner",
	{iface: "StaticClientReconciler", method: "ReconcileStaticClients"}:               "StaticClientReconciler/ConcurrentEquivalentReconcileSucceeds",
}

// AssertConcurrentInteractionCAS pins the atomicity
// [store.InteractionStoreCAS.CompareAndSwap] declares: of several
// callers presenting the same previous state, at most one may be told it
// applied its replacement.
//
// The sequential cases cannot see the difference. A backend that reads
// the record, compares the state in the adapter, and writes the
// replacement back satisfies every one of them and still lets two racers
// both succeed — and the interaction state machine is what the
// authorization endpoint advances, so two winners are two browser tabs
// driving one interaction to completion and two authorization codes
// issued for one consent.
//
// The helper is exported so a volatile backend that hosts interactions
// and nothing else can pin the contract without the full [Run]
// aggregate. It writes the interaction "i-cas-race"; callers must not
// pre-populate that id.
func AssertConcurrentInteractionCAS(t *testing.T, interactions store.InteractionStore, now time.Time) {
	t.Helper()
	cas, stored := seedRacedInteraction(t, interactions, now, "i-cas-race")
	ctx := context.Background()

	errs := race(
		func() { _, _ = cas.Find(ctx, "i-cas-race-warmup") },
		everyRacer(func(i int) error {
			next := *stored
			next.RawState = []byte("racer-" + strconv.Itoa(i))
			return cas.CompareAndSwap(ctx, stored, &next)
		})...,
	)
	winner := assertOneWinner(t, "Interactions().CompareAndSwap", errs)
	for i, err := range errs {
		if err != nil && !errors.Is(err, store.ErrConflict) {
			t.Fatalf("losing CompareAndSwap %d: want ErrConflict, got %v — the caller cannot tell a "+
				"lost race from a broken store and retries a step it must not repeat", i, err)
		}
	}

	got, err := cas.Find(ctx, stored.ID)
	if err != nil {
		t.Fatalf("Find after the race: %v", err)
	}
	want := []byte("racer-" + strconv.Itoa(winner))
	if !bytes.Equal(got.RawState, want) {
		t.Fatalf("RawState = %q after the race, want %q — the state stored is not the one the "+
			"successful swap wrote", got.RawState, want)
	}
}

// AssertConcurrentInteractionDelete is [AssertConcurrentInteractionCAS]
// for the conditional removal: the same previous state presented by
// several callers may retire the interaction exactly once.
//
// The single winner is what lets the endpoint that finished the
// interaction be the one that emits the code. A backend that answered
// nil to every caller would tell each of them it had closed the
// ceremony it was holding.
//
// The helper writes the interaction "i-delete-race"; callers must not
// pre-populate that id.
func AssertConcurrentInteractionDelete(t *testing.T, interactions store.InteractionStore, now time.Time) {
	t.Helper()
	cas, stored := seedRacedInteraction(t, interactions, now, "i-delete-race")
	ctx := context.Background()

	errs := race(
		func() { _, _ = cas.Find(ctx, "i-delete-race-warmup") },
		everyRacer(func(int) error { return cas.DeleteIfUnchanged(ctx, stored) })...,
	)
	assertOneWinner(t, "Interactions().DeleteIfUnchanged", errs)
	for i, err := range errs {
		if err != nil && !errors.Is(err, store.ErrConflict) && !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("losing DeleteIfUnchanged %d: want ErrConflict or ErrNotFound, got %v", i, err)
		}
	}
	if _, err := cas.Find(ctx, stored.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Find after the race: want ErrNotFound, got %v", err)
	}
}

// seedRacedInteraction stores one interaction and returns the CAS handle
// together with the record as the backend stored it, which is the
// previous state every racer presents.
func seedRacedInteraction(
	t *testing.T,
	interactions store.InteractionStore,
	now time.Time,
	id string,
) (store.InteractionStoreCAS, *store.Interaction) {
	t.Helper()
	cas, ok := interactions.(store.InteractionStoreCAS)
	if !ok {
		t.Fatal("InteractionStore must implement InteractionStoreCAS")
	}
	ctx := context.Background()
	seed := &store.Interaction{
		ID:        id,
		ClientID:  "client",
		Step:      "consent",
		RawState:  []byte(`{"step":"consent"}`),
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := cas.Save(ctx, seed); err != nil {
		t.Fatalf("Save %s: %v", id, err)
	}
	stored, err := cas.Find(ctx, id)
	if err != nil {
		t.Fatalf("Find %s: %v", id, err)
	}
	return cas, stored
}

// AssertConcurrentJTIMark pins the first-writer-wins rule
// [store.ConsumedJTIStore.Mark] declares, under the traffic that makes
// it a security property rather than a bookkeeping one.
//
// The replay marker is what stops a captured DPoP proof or client
// assertion from being presented twice, and an attacker replaying one
// does not wait politely for the original to finish. A backend that
// reads the key, finds it free, and then writes hands both callers a nil
// — the replay is accepted, and the sequential case that pins
// ErrAlreadyConsumed for the second Mark never sees it.
//
// The helper marks the jti "jti-mark-race"; callers must not
// pre-populate it.
func AssertConcurrentJTIMark(t *testing.T, jtis store.ConsumedJTIStore, now time.Time) {
	t.Helper()
	ctx := context.Background()
	const jti = "jti-mark-race"

	errs := race(
		func() { _, _ = jtis.Has(ctx, "jti-mark-race-warmup") },
		everyRacer(func(int) error { return jtis.Mark(ctx, jti, now.Add(time.Hour)) })...,
	)
	assertOneWinner(t, "ConsumedJTIs().Mark", errs)
	for i, err := range errs {
		if err != nil && !errors.Is(err, store.ErrAlreadyConsumed) {
			t.Fatalf("losing Mark %d: want ErrAlreadyConsumed, got %v — the caller cannot tell a "+
				"replay from a storage fault, and a fault is retried", i, err)
		}
	}
	present, err := jtis.Has(ctx, jti)
	if err != nil {
		t.Fatalf("Has after the race: %v", err)
	}
	if !present {
		t.Fatal("Has reports the jti free after a Mark reported success: the marker the winner " +
			"recorded is not there, so the next presentation of the same proof is accepted")
	}
	if err := jtis.Mark(ctx, jti, now.Add(time.Hour)); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("Mark after the race: want ErrAlreadyConsumed, got %v", err)
	}
}

// concurrentAuthCodeConsume implements the "AuthorizationCodeConsumeHasOneWinner"
// case.
//
// Tracks: CVE-2026-53518 — an authorization code redeemed by two
// concurrent requests let both succeed instead of exactly one, because
// the store's consume path read-then-wrote the single-use record
// rather than deciding atomically. A backend that passes the
// sequential replay case can still fail this one.
//
// Also tracks: CVE-2026-73179 (Apache CXF JPA provider — single use
// enforced by a non-atomic find-then-delete under READ_COMMITTED).
func concurrentAuthCodeConsume(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	codes := b.Store.AuthorizationCodes()
	if err := codes.Save(ctx, newAuthCode(b.Now(), "ac-race")); err != nil {
		t.Fatalf("Save: %v", err)
	}

	errs := race(
		func() { _, _ = codes.Find(ctx, "ac-race-warmup") },
		everyRacer(func(int) error {
			_, err := codes.Consume(ctx, "ac-race")
			return err
		})...,
	)
	assertOneConsumeWinner(t, "AuthorizationCodes().Consume", errs)

	// The losers converge on the same answer a sequential replay gets, so
	// the token endpoint's replay cascade fires for them.
	if _, err := codes.Consume(ctx, "ac-race"); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("Consume after the race: want ErrAlreadyConsumed, got %v", err)
	}
}

// concurrentRefreshConsume implements the "RefreshConsumeHasOneWinner"
// case.
//
// Tracks: CVE-2026-53517 — concurrent redemption of the same refresh
// token let rotation fork the token family into two live branches
// instead of consuming the predecessor exactly once. Pinned here on
// the Consume half; the rotation-retry half is pinned by
// concurrentRefreshRotation.
func concurrentRefreshConsume(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	refreshes := b.Store.RefreshTokens()
	if err := refreshes.Save(ctx, newRefresh(b.Now(), "rt-race", nil)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	errs := race(
		func() { _, _ = refreshes.Find(ctx, "rt-race-warmup") },
		everyRacer(func(int) error {
			_, err := refreshes.Consume(ctx, "rt-race")
			return err
		})...,
	)
	assertOneConsumeWinner(t, "RefreshTokens().Consume", errs)

	if _, err := refreshes.Consume(ctx, "rt-race"); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("Consume after the race: want ErrAlreadyConsumed, got %v", err)
	}
}

// concurrentPARConsume implements the "PushedAuthRequestConsumeHasOneWinner"
// case.
//
// Tracks: CVE-2026-96446 — a pushed authorization request's request_uri
// was reusable across concurrent /authorize calls, including a
// prompt=none or error path that a lenient implementation may not
// treat as a genuine consumption. The store contract has no such
// distinction: Consume has exactly one winner regardless of what the
// caller does with the result.
func concurrentPARConsume(t *testing.T, f Factory) {
	b := f(t)
	ctx := context.Background()
	pars := b.Store.PushedAuthRequests()
	if err := pars.Save(ctx, newPAR(b.Now(), "urn:par:race")); err != nil {
		t.Fatalf("Save: %v", err)
	}

	errs := race(
		func() { _, _ = pars.Find(ctx, "urn:par:race-warmup") },
		everyRacer(func(int) error {
			_, err := pars.Consume(ctx, "urn:par:race")
			return err
		})...,
	)
	assertOneConsumeWinner(t, "PushedAuthRequests().Consume", errs)

	if _, err := pars.Consume(ctx, "urn:par:race"); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("Consume after the race: want ErrAlreadyConsumed, got %v", err)
	}
}

func concurrentDeviceCodeConsume(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	if err := dc.Save(ctx, newDeviceCode(b.Now(), "dc-race", "AAAA-0401")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := dc.Approve(ctx, "dc-race", "sub-1", b.Now()); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// A device that polls faster than its interval has several polls in
	// flight the moment the user approves; only one may collect tokens.
	errs := race(
		func() { _, _ = dc.FindByDeviceCode(ctx, "dc-race-warmup") },
		everyRacer(func(int) error {
			_, err := dc.Consume(ctx, "dc-race")
			return err
		})...,
	)
	assertOneConsumeWinner(t, "DeviceCodes().Consume", errs)

	if _, err := dc.Consume(ctx, "dc-race"); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("Consume after the race: want ErrAlreadyConsumed, got %v", err)
	}
}

func concurrentCIBAConsume(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	if err := cr.Save(ctx, newCIBARequest(b.Now(), "ar-race")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := cr.Approve(ctx, "ar-race", "sub", "urn:mace:incommon:iap:bronze", b.Now()); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	errs := race(
		func() { _, _ = cr.FindByAuthReqID(ctx, "ar-race-warmup") },
		everyRacer(func(int) error {
			_, err := cr.Consume(ctx, "ar-race")
			return err
		})...,
	)
	assertOneConsumeWinner(t, "CIBARequests().Consume", errs)

	if _, err := cr.Consume(ctx, "ar-race"); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("Consume after the race: want ErrAlreadyConsumed, got %v", err)
	}
}

// concurrentDeviceCodeApproveDeny pins the closed state machine
// [store.DeviceCodeStore.Approve] and [store.DeviceCodeStore.Deny]
// declare: a device sitting at the verification page and a lockout
// striking the same record at once must not both land, because a
// backend that let both through would leave the device holding a
// denied authorization it can still poll into tokens.
func concurrentDeviceCodeApproveDeny(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	const id = "dc-approve-deny-race"
	if err := dc.Save(ctx, newDeviceCode(b.Now(), id, "AAAA-0601")); err != nil {
		t.Fatalf("Save: %v", err)
	}

	errs := race(
		func() { _, _ = dc.FindByDeviceCode(ctx, id+"-warmup") },
		func() error { return dc.Approve(ctx, id, "sub-race", b.Now()) },
		func() error { return dc.Deny(ctx, id, "user_denied") },
	)
	approveErr, denyErr := errs[0], errs[1]
	assertExactlyOneWinsFromPending(t, "DeviceCodes().Approve/Deny", approveErr, denyErr)

	got, err := dc.FindByDeviceCode(ctx, id)
	if err != nil {
		t.Fatalf("FindByDeviceCode after the race: %v", err)
	}
	if approveErr == nil && got.Status != store.DeviceCodeStatusApproved {
		t.Fatalf("Approve won the race but the record reads %v, want Approved", got.Status)
	}
	if denyErr == nil && got.Status != store.DeviceCodeStatusDenied {
		t.Fatalf("Deny won the race but the record reads %v, want Denied", got.Status)
	}
}

// concurrentDeviceCodeApproveDenyByUserCode is
// [concurrentDeviceCodeApproveDeny] for the user_code-keyed pair a
// verification page drives without ever seeing the polling bearer
// device_code.
func concurrentDeviceCodeApproveDenyByUserCode(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	const id, userCode = "dc-approve-deny-usercode-race", "AAAA-0602"
	if err := dc.Save(ctx, newDeviceCode(b.Now(), id, userCode)); err != nil {
		t.Fatalf("Save: %v", err)
	}

	errs := race(
		func() { _, _ = dc.FindByDeviceCode(ctx, id+"-warmup") },
		func() error { return dc.ApproveByUserCode(ctx, userCode, "sub-race", b.Now()) },
		func() error { return dc.DenyByUserCode(ctx, userCode, "user_denied") },
	)
	approveErr, denyErr := errs[0], errs[1]
	assertExactlyOneWinsFromPending(t, "DeviceCodes().ApproveByUserCode/DenyByUserCode", approveErr, denyErr)

	got, err := dc.FindByDeviceCode(ctx, id)
	if err != nil {
		t.Fatalf("FindByDeviceCode after the race: %v", err)
	}
	if approveErr == nil && got.Status != store.DeviceCodeStatusApproved {
		t.Fatalf("ApproveByUserCode won the race but the record reads %v, want Approved", got.Status)
	}
	if denyErr == nil && got.Status != store.DeviceCodeStatusDenied {
		t.Fatalf("DenyByUserCode won the race but the record reads %v, want Denied", got.Status)
	}
}

// concurrentDeviceCodeRevokeConsume pins the race
// [store.DeviceCodeStore.Revoke] documents explicitly: a device polling
// the instant its user approves races a concurrent revocation of the
// same authorization. Unlike Approve-vs-Deny, Revoke reports nil on
// either outcome — the two operations must settle on exactly one
// terminal transition (Denied or Consumed) rather than each producing
// its own.
func concurrentDeviceCodeRevokeConsume(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	const id = "dc-revoke-consume-race"
	if err := dc.Save(ctx, newDeviceCode(b.Now(), id, "AAAA-0603")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := dc.Approve(ctx, id, "sub-race", b.Now()); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	errs := race(
		func() { _, _ = dc.FindByDeviceCode(ctx, id+"-warmup") },
		func() error { return dc.Revoke(ctx, id, "device_revoked") },
		func() error { _, err := dc.Consume(ctx, id); return err },
	)
	revokeErr, consumeErr := errs[0], errs[1]
	if revokeErr != nil {
		t.Fatalf("Revoke: %v — Revoke MUST report nil whichever transition wins", revokeErr)
	}

	got, err := dc.FindByDeviceCode(ctx, id)
	if err != nil {
		t.Fatalf("FindByDeviceCode after the race: %v", err)
	}
	switch got.Status {
	case store.DeviceCodeStatusDenied:
		if !errors.Is(consumeErr, store.ErrConflict) {
			t.Fatalf("Revoke won but Consume = %v, want ErrConflict", consumeErr)
		}
	case store.DeviceCodeStatusConsumed:
		if consumeErr != nil {
			t.Fatalf("Consume won the race but returned %v", consumeErr)
		}
	default:
		t.Fatalf("terminal status = %v, want Denied or Consumed", got.Status)
	}
}

// concurrentDeviceCodeSameUserCodeSave pins the collision check
// [store.DeviceCodeStore.Save] requires to be atomic with the write: of
// several device authorization requests drawing the same user_code at
// once, exactly one may land and the rest get [store.ErrAlreadyExists],
// the answer the library retries with a fresh code on. A lookup-then-insert
// backend lets every one of them in, and the verification page then
// approves whichever record its lookup returns while the other devices
// poll records nobody can approve.
func concurrentDeviceCodeSameUserCodeSave(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	const userCode = "AAAA-0604"

	errs := race(
		func() { _, _ = dc.FindByUserCode(ctx, "AAAA-0605") },
		everyRacer(func(i int) error {
			return dc.Save(ctx, newDeviceCode(b.Now(), "dc-usercode-race-"+strconv.Itoa(i), userCode))
		})...,
	)
	winner := assertOneWinner(t, "DeviceCodes().Save", errs)
	for i, err := range errs {
		if err != nil && !errors.Is(err, store.ErrAlreadyExists) {
			t.Fatalf("losing Save %d: want ErrAlreadyExists, got %v — the library retries only on "+
				"that answer, so the device authorization request fails instead", i, err)
		}
	}

	for i := range concurrentRacers {
		_, err := dc.FindByDeviceCode(ctx, "dc-usercode-race-"+strconv.Itoa(i))
		switch {
		case i == winner && err != nil:
			t.Fatalf("FindByDeviceCode for the winning Save: %v", err)
		case i != winner && !errors.Is(err, store.ErrNotFound):
			t.Fatalf("FindByDeviceCode for refused Save %d: want ErrNotFound, got %v — "+
				"the record landed although Save reported a collision", i, err)
		}
	}
}

// concurrentCIBAApproveDeny is [concurrentDeviceCodeApproveDeny] for the
// CIBA backchannel-authentication record, which closes the same
// Pending-to-{Approved,Denied} state machine.
func concurrentCIBAApproveDeny(t *testing.T, f Factory) {
	b := f(t)
	cr := requireCIBA(t, b.Store)
	ctx := context.Background()
	const id = "ar-approve-deny-race"
	req := newCIBARequest(b.Now(), id)
	if err := cr.Save(ctx, req); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// req.Subject is already non-empty ([newCIBARequest] seeds it), so
	// Approve must be given that same subject: a mismatch trips
	// [store.CIBARequestStore.Approve]'s own ErrConflict independently of
	// which racer reaches Pending first, which would test the wrong rule.
	errs := race(
		func() { _, _ = cr.FindByAuthReqID(ctx, id+"-warmup") },
		func() error {
			return cr.Approve(ctx, id, req.Subject, "urn:mace:incommon:iap:bronze", b.Now())
		},
		func() error { return cr.Deny(ctx, id, "user_denied") },
	)
	approveErr, denyErr := errs[0], errs[1]
	assertExactlyOneWinsFromPending(t, "CIBARequests().Approve/Deny", approveErr, denyErr)

	got, err := cr.FindByAuthReqID(ctx, id)
	if err != nil {
		t.Fatalf("FindByAuthReqID after the race: %v", err)
	}
	if approveErr == nil && got.Status != store.CIBARequestStatusApproved {
		t.Fatalf("Approve won the race but the record reads %v, want Approved", got.Status)
	}
	if denyErr == nil && got.Status != store.CIBARequestStatusDenied {
		t.Fatalf("Deny won the race but the record reads %v, want Denied", got.Status)
	}
}

// concurrentRefreshRotation drives the RFC 9700 grace window under the
// traffic it was written for: a client whose token response was lost
// retries, and the retries arrive together.
//
// Exactly one rotation may install the successor, and the cached
// response the predecessor carries afterwards MUST be the one that
// rotation sealed. A backend that let a losing attempt write its own
// copy would answer the client's retry with a response describing tokens
// that were never issued.
//
// Tracks: CVE-2026-53517 — concurrent redemption of the same refresh
// token forked rotation into two live successor branches. Pinned here
// on the rotation-retry half; the plain Consume half is pinned by
// concurrentRefreshConsume.
func concurrentRefreshRotation(t *testing.T, f Factory) {
	b := f(t)
	refreshes := b.Store.RefreshTokens()
	retry, ok := refreshes.(store.RefreshRetryResponseStore)
	if !ok {
		t.Skipf("backend %T does not implement store.RefreshRetryResponseStore", refreshes)
	}
	ctx := context.Background()

	predecessor := newRefresh(b.Now(), "rt-rotate-race-parent", nil)
	if err := refreshes.Save(ctx, predecessor); err != nil {
		t.Fatalf("Save predecessor: %v", err)
	}
	if _, err := refreshes.Consume(ctx, predecessor.ID); err != nil {
		t.Fatalf("Consume predecessor: %v", err)
	}

	sealed := func(i int) []byte { return []byte("sealed-response-" + strconv.Itoa(i)) }
	errs := race(
		func() { _, _ = refreshes.Find(ctx, "rt-rotate-race-warmup") },
		everyRacer(func(i int) error {
			successor := newRefresh(b.Now(), "rt-rotate-race-child", &predecessor.ID)
			return retry.SaveRotationWithRetry(ctx, successor, sealed(i))
		})...,
	)
	winner := assertOneWinner(t, "RefreshTokens().SaveRotationWithRetry", errs)

	if _, err := refreshes.Find(ctx, "rt-rotate-race-child"); err != nil {
		t.Fatalf("Find successor after the race: %v", err)
	}
	got, err := retry.LoadRetryResponse(ctx, predecessor.ID)
	if err != nil {
		t.Fatalf("LoadRetryResponse: %v", err)
	}
	if !bytes.Equal(got, sealed(winner)) {
		t.Errorf("LoadRetryResponse = %q, want %q — the cached response is not the one the successful rotation sealed",
			got, sealed(winner))
	}
}

// concurrentRefreshRotationRevokeChain pins the rule
// [store.RefreshTokenStore.Save] declares for a rotation: the
// parent-still-live check and the insert are one atomic operation. A
// replay cascade revoking the chain races the legitimate client's
// rotation, and whichever lands first, the successor MUST NOT be
// redeemable afterwards — either Save refused it with
// [store.ErrAlreadyConsumed], or it landed before the cascade and the
// cascade revoked it. A backend that checks the parent and then inserts
// lets the successor land after the cascade scanned, keeping the chain
// RFC 9700 §2.2.2 requires dead alive until natural expiry.
//
// Each racer pair works on its own chain, so one race exercises
// [concurrentRacers] interleavings.
func concurrentRefreshRotationRevokeChain(t *testing.T, f Factory) {
	b := f(t)
	refreshes := b.Store.RefreshTokens()
	ctx := context.Background()

	roots := make([]*store.RefreshToken, concurrentRacers)
	children := make([]*store.RefreshToken, concurrentRacers)
	attempts := make([]func() error, 0, 2*concurrentRacers)
	for i := range concurrentRacers {
		roots[i] = newRefresh(b.Now(), "rt-revoke-race-root-"+strconv.Itoa(i), nil)
		if err := refreshes.Save(ctx, roots[i]); err != nil {
			t.Fatalf("Save root %d: %v", i, err)
		}
		children[i] = newRefresh(b.Now(), "rt-revoke-race-child-"+strconv.Itoa(i), &roots[i].ID)
		attempts = append(attempts,
			func() error { return refreshes.Save(ctx, children[i]) },
			func() error { return refreshes.RevokeChain(ctx, roots[i].ID) },
		)
	}

	errs := race(func() { _, _ = refreshes.Find(ctx, "rt-revoke-race-warmup") }, attempts...)
	for i := range concurrentRacers {
		saveErr, revokeErr := errs[2*i], errs[2*i+1]
		if revokeErr != nil {
			t.Fatalf("RevokeChain %d: %v", i, revokeErr)
		}
		if saveErr != nil && !errors.Is(saveErr, store.ErrAlreadyConsumed) {
			t.Fatalf("rotation Save %d racing RevokeChain: want nil or ErrAlreadyConsumed, got %v", i, saveErr)
		}
		assertRevoked(t, b.Store, children[i].ID)
	}
}

// concurrentRevokeGrant pins the tombstone's two horizons under parallel
// cascades. A logout, a replay detection, and an operator revocation can
// all target one grant at the same instant, each computing its own
// RevokedAt and its own retention.
//
// Both horizons MUST converge on the widest value supplied. A backend
// that reads the row and writes back what it decided lets the cascade
// that read first land last: RevokedAt then rewinds, and every access
// token minted between the two instants — the ones the later cascade
// existed to kill — starts verifying again.
func concurrentRevokeGrant(t *testing.T, f Factory) {
	b := f(t)
	gr := requireGrantRevocations(t, b.Store)
	ctx := context.Background()
	now := b.Now()

	errs := race(
		func() { _, _ = gr.IsRevoked(ctx, "grant-race-warmup", "", now) },
		everyRacer(func(i int) error {
			return gr.RevokeGrant(ctx, store.GrantTombstone{
				GrantID:   "grant-race",
				RevokedAt: now.Add(time.Duration(i) * time.Second),
				ExpiresAt: now.Add(time.Duration(i+1) * time.Hour),
				Reason:    "code_replay",
			})
		})...,
	)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent RevokeGrant %d: %v", i, err)
		}
	}

	newest := now.Add(time.Duration(concurrentRacers-1) * time.Second)
	expectRevoked(t, gr, ctx, "grant-race", "", newest, true,
		"RevokedAt did not advance to the latest cascade: tokens minted before it verify again")
	expectRevoked(t, gr, ctx, "grant-race", "", newest.Add(time.Nanosecond), false,
		"RevokedAt advanced past every cascade: tokens minted after the last one were revoked")

	// A cutoff past every retention but the widest MUST leave the row: it
	// proves ExpiresAt converged on the longest-lived token's horizon
	// rather than on whichever cascade wrote last.
	widest := now.Add(time.Duration(concurrentRacers) * time.Hour)
	n, err := gr.GC(ctx, widest.Add(-30*time.Minute))
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if n != 0 {
		t.Fatalf("GC dropped %d rows: the tombstone kept a retention shorter than %s", n, widest)
	}
}

// concurrentIATSingleUse drives the ceiling
// [store.InitialAccessTokenStore.IncrementUses] declares atomic under the
// traffic that makes the declaration matter: one Initial Access Token
// handed to an automated onboarding job that registers several clients at
// once, or leaked and replayed in parallel.
//
// A backend that reads the counter, decides, and writes it back passes
// every sequential registration case in the harness and then admits N
// clients on a single-use credential, because each racer reads the same
// pre-increment value. The ceiling is what the operator was promised when
// they minted the token, so it is asserted three ways: the number of
// callers told "yes", the answer every other caller got, and the counter
// the token carries afterwards.
func concurrentIATSingleUse(t *testing.T, f Factory) {
	concurrentIATIncrementUses(t, f, 0, 1, concurrentRacers)
}

// concurrentIATMultiUse is [concurrentIATSingleUse] for the multi-use
// tokens an operator mints for tenant onboarding. It exists because the
// single-use variant alone is passed by a backend that hard-codes a
// ceiling of one and ignores MaxUses entirely: such a backend would
// reject the second and third registration of an invitation that was
// paid for, and the single-use case cannot see it.
func concurrentIATMultiUse(t *testing.T, f Factory) {
	concurrentIATIncrementUses(t, f, 3, 3, concurrentRacers)
}

// concurrentIATEveryUse races as many registrations as the token allows.
// A backend that gives up after some lost rounds refuses part of them while
// uses remain; the racers outnumber any such retry budget.
func concurrentIATEveryUse(t *testing.T, f Factory) {
	const uses = 4 * concurrentRacers
	concurrentIATIncrementUses(t, f, uses, uses, uses)
}

func concurrentIATIncrementUses(t *testing.T, f Factory, maxUses, ceiling, racers int) {
	b := f(t)
	s := requireIATStore(t, b.Store)
	ctx := context.Background()
	tok := newIAT(b.Now(), "iat-race", "hash-race")
	tok.MaxUses = maxUses
	if err := s.Put(ctx, tok); err != nil {
		t.Fatalf("Put: %v", err)
	}

	counts := make([]int, racers)
	attempts := make([]func() error, racers)
	for i := range attempts {
		attempts[i] = func() error {
			var err error
			counts[i], err = s.IncrementUses(ctx, tok.ID)
			return err
		}
	}
	errs := race(func() { _, _ = s.GetByHash(ctx, "hash-race-warmup") }, attempts...)
	seen := map[int]bool{}
	for _, i := range assertWinners(t, "InitialAccessTokens().IncrementUses", errs, ceiling) {
		if counts[i] < 1 || counts[i] > ceiling || seen[counts[i]] {
			t.Fatalf("IncrementUses %d returned %d: want each count from 1 to %d once", i, counts[i], ceiling)
		}
		seen[counts[i]] = true
	}
	for i, err := range errs {
		if err != nil && !errors.Is(err, store.ErrConflict) {
			t.Fatalf("IncrementUses %d past the ceiling: want ErrConflict, got %v — "+
				"the caller cannot tell a replay race from an absent or broken token", i, err)
		}
	}

	// The counter has to agree with the verdicts. A backend that answered
	// the right number of callers but let the lost updates overwrite each
	// other leaves a token that reads as unspent, and the next
	// registration is admitted on a credential already at its ceiling.
	got, err := s.GetByHash(ctx, tok.HashedValue)
	if err != nil {
		t.Fatalf("GetByHash after the race: %v", err)
	}
	if got.Uses != ceiling {
		t.Fatalf("Uses = %d after %d concurrent increments, want the ceiling %d",
			got.Uses, racers, ceiling)
	}
	if _, err := s.IncrementUses(ctx, tok.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("IncrementUses after the race: want ErrConflict, got %v", err)
	}
}

// grantAmendAttempts bounds the retries [amendGrantScope] makes. It is
// far more generous than the bound the OP itself applies to a contended
// grant, because the traffic differs: the OP retries a user racing
// themselves across two tabs, while this case deliberately drives every
// racer at one record, and an optimistic backend hands out one commit per
// round.
const grantAmendAttempts = 4 * concurrentRacers

// concurrentGrantAmend drives the read-amend-write cycle
// [store.GrantStore.Save] declares backends must make safe, under the
// traffic the declaration names: several authorizations for the same
// (subject, client) completing at once, each adding a scope to what the
// record already holds.
//
// The union is the whole point. A grant is amended, not replaced, so a
// backend that neither locks the row nor rejects a stale basis lets the
// writer that read first land last: the scope the other authorization
// recorded disappears while both users are told their consent was
// stored, and the client that was granted it gets an access_denied on a
// scope the user approved.
//
// The cycle runs inside a transaction because that is the only shape in
// which either permitted defence exists — a row lock has to span the read
// and the write, and a rejected write has to have a basis to compare
// against — and it is the shape the OP itself uses on every path that
// amends a grant. Backends that do not implement [store.Transactional]
// never see that cycle and are skipped.
func concurrentGrantAmend(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	base := newGrant(b.Now(), "grant-amend-race", "sub-amend", "client-amend")
	base.Scope = []string{"openid"}
	if err := b.Store.Grants().Save(ctx, base); err != nil {
		t.Fatalf("Save: %v", err)
	}

	errs := race(
		func() { _, _ = b.Store.Grants().Find(ctx, base.ID+"-warmup") },
		everyRacer(func(i int) error {
			return amendGrantScope(ctx, txr, base.ID, amendedScope(i))
		})...,
	)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent amend %d: %v — every amendment is one a re-read reproduces, "+
				"so a caller that keeps re-reading has to be able to land it", i, err)
		}
	}

	got, err := b.Store.Grants().Find(ctx, base.ID)
	if err != nil {
		t.Fatalf("Find after the race: %v", err)
	}
	for i := range concurrentRacers {
		if !slices.Contains(got.Scope, amendedScope(i)) {
			t.Fatalf("scope %q is missing from %v: an amendment that reported success was overwritten "+
				"by one that read the record before it",
				amendedScope(i), got.Scope)
		}
	}
	if !slices.Contains(got.Scope, "openid") {
		t.Fatalf("the scope the grant started with is missing from %v", got.Scope)
	}
}

// firstGrantRounds repeats the race of two first authorizations, and
// firstGrantOverlap keeps both between their read and their write: a network
// round trip, widened so that they overlap.
const (
	firstGrantRounds  = 3
	firstGrantOverlap = 20 * time.Millisecond
)

// concurrentFirstGrants lets two authorizations of one user and client that has
// no grant yet run at once. There is no row to lock and no version to compare,
// so a backend that guards only the amendment commits a grant for each, and
// FindBySubjectClient then forgets one of the two consents.
func concurrentFirstGrants(t *testing.T, f Factory) {
	b := f(t)
	txr := requireTransactional(t, b.Store)
	ctx := context.Background()
	for round := range firstGrantRounds {
		subject := "sub-first-" + strconv.Itoa(round)
		authorize := func(scope string) func() error {
			return func() error {
				g := newGrant(b.Now(), subject+"-"+scope, subject, "client-first")
				g.Scope = []string{scope}
				return addToPairGrant(ctx, txr, g)
			}
		}
		// The second time a grant was there before and has been revoked.
		for range 2 {
			errs := race(
				func() { _, _ = b.Store.Grants().Find(ctx, subject+"-warmup") },
				authorize("scope-a"), authorize("scope-b"),
			)
			if err := errors.Join(errs...); err != nil {
				t.Fatalf("two first authorizations at once: %v", err)
			}
			g := assertOneGrant(t, b, subject)
			if err := b.Store.Grants().Delete(ctx, g.ID); err != nil {
				t.Fatalf("Delete: %v", err)
			}
		}
	}
}

func assertOneGrant(t *testing.T, b Backend, subject string) *store.Grant {
	t.Helper()
	got, err := b.Store.Grants().ListBySubject(context.Background(), subject)
	if err != nil {
		t.Fatalf("ListBySubject: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("%d grants for one user and client after two first authorizations at once, want 1", len(got))
	}
	if !slices.Contains(got[0].Scope, "scope-a") || !slices.Contains(got[0].Scope, "scope-b") {
		t.Fatalf("the grant holds %v, want the scopes of both authorizations", got[0].Scope)
	}
	return got[0]
}

// addToPairGrant adds the scopes of g to the grant of its user and client, or
// saves g when there is none, and starts over on [store.ErrConflict].
func addToPairGrant(ctx context.Context, txr store.Transactional, g *store.Grant) error {
	var err error
	for range grantAmendAttempts {
		if err = addToPairGrantOnce(ctx, txr, g); !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return err
}

func addToPairGrantOnce(ctx context.Context, txr store.Transactional, g *store.Grant) error {
	tx, err := txr.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	held, err := tx.Grants().FindBySubjectClient(ctx, g.Subject, g.ClientID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		held = g
	case err != nil:
		return err
	default:
		held.Scope = append(slices.Clone(held.Scope), g.Scope...)
	}
	time.Sleep(firstGrantOverlap)
	if err := tx.Grants().Save(ctx, held); err != nil {
		return err
	}
	return tx.Commit()
}

func amendedScope(i int) string { return "scope-" + strconv.Itoa(i) }

// amendGrantScope runs one read-amend-write cycle against a grant,
// re-driving the whole cycle when the backend reports the basis it read
// is no longer current. Retrying is what the contract asks of a caller:
// [store.GrantStore.Save] lets a backend answer [store.ErrConflict]
// instead of locking, and nothing about a losing attempt was invalid —
// the amendment it carried is one a re-read reproduces exactly.
func amendGrantScope(ctx context.Context, txr store.Transactional, id, scope string) error {
	var err error
	for attempt := 1; attempt <= grantAmendAttempts; attempt++ {
		if err = amendGrantScopeOnce(ctx, txr, id, scope); err == nil || !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return err
}

func amendGrantScopeOnce(ctx context.Context, txr store.Transactional, id, scope string) error {
	tx, err := txr.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	g, err := tx.Grants().Find(ctx, id)
	if err != nil {
		return err
	}
	g.Scope = append(slices.Clone(g.Scope), scope)
	if err := tx.Grants().Save(ctx, g); err != nil {
		return err
	}
	return tx.Commit()
}

// pollRaceRounds repeats the poll races: whether a stale poll lands after
// the redemption is down to one interleaving per round.
const pollRaceRounds = 8

// concurrentDeviceCodePollConsume pins that a poll observation never undoes
// a transition. A backend that reads the record, stamps the poll and writes
// the whole record back restores Approved over Consumed, and one approval
// then issues tokens twice.
func concurrentDeviceCodePollConsume(t *testing.T, f Factory) {
	b := f(t)
	dc := requireDeviceCodes(t, b.Store)
	ctx := context.Background()
	for round := range pollRaceRounds {
		id := "dc-poll-consume-" + strconv.Itoa(round)
		if err := dc.Save(ctx, newDeviceCode(b.Now(), id, "AAAA-07"+strconv.Itoa(10+round))); err != nil {
			t.Fatalf("Save: %v", err)
		}
		if err := dc.Approve(ctx, id, "sub-race", b.Now()); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		racePollsAgainstConsume(t,
			func() { _, _ = dc.FindByDeviceCode(ctx, id+"-warmup") },
			func(i int) error {
				return dc.RecordPoll(ctx, id, b.Now().Add(time.Duration(i)*time.Second), 5*time.Second)
			},
			func() error { _, err := dc.Consume(ctx, id); return err },
		)
	}
}

// concurrentCIBAPollConsume is [concurrentDeviceCodePollConsume] for
// [store.CIBARequestStore].
func concurrentCIBAPollConsume(t *testing.T, f Factory) {
	b := f(t)
	requests := requireCIBA(t, b.Store)
	ctx := context.Background()
	for round := range pollRaceRounds {
		req := newCIBARequest(b.Now(), "ciba-poll-consume-"+strconv.Itoa(round))
		if err := requests.Save(ctx, req); err != nil {
			t.Fatalf("Save: %v", err)
		}
		if err := requests.Approve(ctx, req.ID, req.Subject, "", b.Now()); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		racePollsAgainstConsume(t,
			func() { _, _ = requests.FindByAuthReqID(ctx, req.ID+"-warmup") },
			func(i int) error {
				return requests.RecordPoll(ctx, req.ID, b.Now().Add(time.Duration(i)*time.Second), 5*time.Second)
			},
			func() error { _, err := requests.Consume(ctx, req.ID); return err },
		)
	}
}

// racePollsAgainstConsume races one redemption against several polls, then
// redeems again: only the raced redemption may succeed.
func racePollsAgainstConsume(t *testing.T, warm func(), poll func(i int) error, consume func() error) {
	t.Helper()
	attempts := append([]func() error{consume}, everyRacer(poll)...)
	for i, err := range race(warm, attempts...) {
		if err != nil {
			t.Fatalf("attempt %d (0 is Consume, the rest RecordPoll): %v", i, err)
		}
	}
	if err := consume(); !errors.Is(err, store.ErrAlreadyConsumed) {
		t.Fatalf("second Consume after polls raced the first = %v, want ErrAlreadyConsumed", err)
	}
}
