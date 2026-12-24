package contract

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op/store"
)

// This file holds the cases of the optional compare-and-swap extensions
// whose substore also accepts an unconditional write:
// [store.ClientRegistryCAS] and [store.SSFStreamStoreCAS].

//nolint:gochecknoglobals // sub-test table; declared once so [Run] and the coverage check can iterate.
var clientRegistryCASCases = []subtest{
	{"AppliesOnTheTokenRead", clientCASApplies},
	{"SpentTokenConflicts", clientCASConflict},
	{"MissingRecordIsNotFound", clientCASMissing},
	{"MatchesVerbatim", clientCASVerbatim},
	{"ConcurrentCompareAndSwapHasOneWinner", clientCASRace},
}

const casClientID = "client-cas"

// seedClientCAS registers a client with its registration access token and
// returns the extension, skipping a backend that does not provide it.
func seedClientCAS(t *testing.T, f Factory) (store.ClientRegistryCAS, Backend, *store.RegistrationAccessToken) {
	t.Helper()
	b := f(t)
	cas := requireCapability[store.ClientRegistryCAS](t, requireRegistry(t, b.Store))
	ctx := context.Background()
	if err := cas.RegisterClient(ctx, casClient("before")); err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	token := newRAT(b.Now(), casClientID, "hash-before")
	if err := b.Store.RegistrationAccessTokens().Put(ctx, token); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return cas, b, token
}

func casClient(name string) *store.Client {
	return &store.Client{
		ID:           casClientID,
		ClientName:   name,
		RedirectURIs: []string{"https://rp.example.com/cb"},
		Source:       store.ClientSourceDynamic,
	}
}

func assertClientCASState(t *testing.T, cas store.ClientRegistryCAS, b Backend, name, hash string) {
	t.Helper()
	ctx := context.Background()
	c, err := cas.GetClient(ctx, casClientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	token, err := b.Store.RegistrationAccessTokens().GetByClientID(ctx, casClientID)
	if err != nil {
		t.Fatalf("GetByClientID: %v", err)
	}
	if c.ClientName != name || token.HashedValue != hash {
		t.Fatalf("stored client %q with token %q, want %q with %q", c.ClientName, token.HashedValue, name, hash)
	}
}

func clientCASApplies(t *testing.T, f Factory) {
	cas, b, previous := seedClientCAS(t, f)
	ctx := context.Background()
	next := newRAT(b.Now().Add(time.Minute), casClientID, "hash-after")
	updated := casClient("after")
	updated.UserInfoSignedResponseAlg = "ES256"
	if err := cas.CompareAndSwapClient(ctx, updated, previous, next); err != nil {
		t.Fatalf("CompareAndSwapClient: %v", err)
	}
	assertClientCASState(t, cas, b, "after", "hash-after")
	got, err := cas.GetClient(ctx, casClientID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if got.UserInfoSignedResponseAlg != "ES256" {
		t.Fatalf("UserInfoSignedResponseAlg after the swap = %q, want ES256", got.UserInfoSignedResponseAlg)
	}
}

func clientCASConflict(t *testing.T, f Factory) {
	cas, b, _ := seedClientCAS(t, f)
	spent := newRAT(b.Now(), casClientID, "hash-spent")
	next := newRAT(b.Now(), casClientID, "hash-after")
	err := cas.CompareAndSwapClient(context.Background(), casClient("after"), spent, next)
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("CompareAndSwapClient with a rotated token: want ErrConflict, got %v", err)
	}
	assertClientCASState(t, cas, b, "before", "hash-before")
}

func clientCASMissing(t *testing.T, f Factory) {
	cas, b, previous := seedClientCAS(t, f)
	ctx := context.Background()
	next := newRAT(b.Now(), casClientID, "hash-after")

	if err := cas.DeleteClient(ctx, casClientID); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	if err := cas.CompareAndSwapClient(ctx, casClient("after"), previous, next); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("CompareAndSwapClient without the client: want ErrNotFound, got %v", err)
	}
	token, err := b.Store.RegistrationAccessTokens().GetByClientID(ctx, casClientID)
	if err != nil || token.HashedValue != "hash-before" {
		t.Fatalf("token after a refused swap = %+v, %v; want hash-before", token, err)
	}

	if err := cas.RegisterClient(ctx, casClient("before")); err != nil {
		t.Fatalf("RegisterClient again: %v", err)
	}
	if err := b.Store.RegistrationAccessTokens().Delete(ctx, casClientID); err != nil {
		t.Fatalf("Delete token: %v", err)
	}
	if err := cas.CompareAndSwapClient(ctx, casClient("after"), previous, next); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("CompareAndSwapClient without the token: want ErrNotFound, got %v", err)
	}
	c, err := cas.GetClient(ctx, casClientID)
	if err != nil || c.ClientName != "before" {
		t.Fatalf("client after a refused swap = %+v, %v; want it unchanged", c, err)
	}
}

// clientCASRace pins that one registration access token authorises one
// update: every racer presents the same token, and the stored client and
// token must both be the winner's.
func clientCASRace(t *testing.T, f Factory) {
	cas, b, previous := seedClientCAS(t, f)
	ctx := context.Background()
	errs := race(
		func() { _, _ = cas.GetClient(ctx, "cas-race-warmup") },
		everyRacer(func(i int) error {
			n := strconv.Itoa(i)
			return cas.CompareAndSwapClient(ctx, casClient("racer-"+n), previous, newRAT(b.Now(), casClientID, "hash-"+n))
		})...,
	)
	winner := strconv.Itoa(assertOneWinner(t, "CompareAndSwapClient", errs))
	assertLosersConflict(t, "CompareAndSwapClient", errs)
	assertClientCASState(t, cas, b, "racer-"+winner, "hash-"+winner)
}

func assertLosersConflict(t *testing.T, op string, errs []error) {
	t.Helper()
	for i, err := range errs {
		if err != nil && !errors.Is(err, store.ErrConflict) {
			t.Fatalf("losing %s %d: want ErrConflict, got %v", op, i, err)
		}
	}
}

//nolint:gochecknoglobals // sub-test table; declared once so the Run* entry point and the coverage check can iterate.
var ssfCASCases = []factorCase[SSFBackend]{
	{"CompareAndSwapAppliesOnTheStreamRead", ssfCASApplies},
	{"CompareAndSwapRefusesAStaleStream", ssfCASConflict},
	{"CompareAndSwapMissingStream", ssfCASMissing},
	{"ConcurrentCompareAndSwapHasOneWinner", ssfCASRace},
}

// seedSSFCAS creates a poll stream holding one ordinary event and returns
// the extension with the stream as a read reports it.
func seedSSFCAS(t *testing.T, b SSFBackend) (store.SSFStreamStoreCAS, *store.SSFStream) {
	t.Helper()
	cas := requireCapability[store.SSFStreamStoreCAS](t, b.Streams)
	ctx := context.Background()
	s := ssfStream("stream-cas", "client-cas", store.SSFStreamEnabled)
	s.Delivery = store.SSFDelivery{Method: store.SSFDeliveryPoll}
	if err := b.Streams.Create(ctx, s); err != nil {
		t.Fatalf("Create: %v", err)
	}
	enqueueSSF(t, b, ssfEvent("event-cas", s.ID, store.SSFEventKindEvent, store.SSFDeliveryPoll))
	stored, err := b.Streams.Get(ctx, s.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	return cas, stored
}

// advancedSSF is s as a writer stores it after changing its status.
func advancedSSF(s *store.SSFStream, status store.SSFStreamStatus, by time.Duration) *store.SSFStream {
	next := *s
	next.Status = status
	next.UpdatedAt = s.UpdatedAt.Add(by)
	return &next
}

func assertSSFCASState(t *testing.T, b SSFBackend, want *store.SSFStream, jtis ...string) {
	t.Helper()
	ctx := context.Background()
	got, err := b.Streams.Get(ctx, want.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	assertSSFStreamEqual(t, got, want)
	pending, _, err := b.Events.Pending(ctx, want.ID, 100)
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if have := ssfJTIs(pending); fmt.Sprint(have) != fmt.Sprint(jtis) {
		t.Fatalf("pending events = %v, want %v", have, jtis)
	}
}

func ssfCASApplies(t *testing.T, b SSFBackend) {
	t.Helper()
	cas, stored := seedSSFCAS(t, b)
	next := advancedSSF(stored, store.SSFStreamDisabled, time.Microsecond)
	notice := ssfEvent("notice-cas", stored.ID, store.SSFEventKindStreamUpdated, store.SSFDeliveryPoll)
	if err := cas.CompareAndSwap(context.Background(), stored, next, notice); err != nil {
		t.Fatalf("CompareAndSwap: %v", err)
	}
	assertSSFCASState(t, b, next, "notice-cas")
}

// ssfCASConflict pins the case the extension exists for: a writer holding
// the enabled stream must not write over the receiver's later disable.
func ssfCASConflict(t *testing.T, b SSFBackend) {
	t.Helper()
	cas, stored := seedSSFCAS(t, b)
	ctx := context.Background()
	disabled := advancedSSF(stored, store.SSFStreamDisabled, time.Microsecond)
	if err := b.Streams.Update(ctx, disabled, nil); err != nil {
		t.Fatalf("Update: %v", err)
	}
	stale := advancedSSF(stored, store.SSFStreamEnabled, time.Second)
	notice := ssfEvent("notice-stale", stored.ID, store.SSFEventKindStreamUpdated, store.SSFDeliveryPoll)
	if err := cas.CompareAndSwap(ctx, stored, stale, notice); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("CompareAndSwap from a superseded stream: want ErrConflict, got %v", err)
	}
	assertSSFCASState(t, b, disabled)
}

func ssfCASMissing(t *testing.T, b SSFBackend) {
	t.Helper()
	cas := requireCapability[store.SSFStreamStoreCAS](t, b.Streams)
	missing := ssfStream("missing", "client-missing", store.SSFStreamEnabled)
	next := advancedSSF(missing, store.SSFStreamPaused, time.Second)
	if err := cas.CompareAndSwap(context.Background(), missing, next, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("CompareAndSwap missing stream: want ErrNotFound, got %v", err)
	}
}

func ssfCASRace(t *testing.T, b SSFBackend) {
	t.Helper()
	cas, stored := seedSSFCAS(t, b)
	ctx := context.Background()
	nextOf := func(i int) *store.SSFStream {
		next := advancedSSF(stored, store.SSFStreamEnabled, time.Duration(i+1)*time.Microsecond)
		next.Description = "racer-" + strconv.Itoa(i)
		return next
	}
	errs := race(
		func() { _, _ = b.Streams.Get(ctx, "ssf-cas-warmup") },
		everyRacer(func(i int) error { return cas.CompareAndSwap(ctx, stored, nextOf(i), nil) })...,
	)
	winner := assertOneWinner(t, "SSFStreams().CompareAndSwap", errs)
	assertLosersConflict(t, "SSFStreams().CompareAndSwap", errs)
	assertSSFCASState(t, b, nextOf(winner), "event-cas")
}
