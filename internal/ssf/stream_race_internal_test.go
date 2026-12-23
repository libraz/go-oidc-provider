package ssf

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/libraz/go-oidc-provider/op/store"
)

// racedStreams runs race once, right before the first write of a stream.
type racedStreams struct {
	store.SSFStreamStoreCAS
	race func()
}

func (s *racedStreams) runRace() {
	if race := s.race; race != nil {
		s.race = nil
		race()
	}
}

func (s *racedStreams) Update(ctx context.Context, next *store.SSFStream, notice *store.SSFEvent) error {
	s.runRace()
	return s.SSFStreamStoreCAS.Update(ctx, next, notice)
}

func (s *racedStreams) CompareAndSwap(ctx context.Context, previous, next *store.SSFStream, notice *store.SSFEvent) error {
	s.runRace()
	return s.SSFStreamStoreCAS.CompareAndSwap(ctx, previous, next, notice)
}

func newRacedFixture(t *testing.T) (*mgmtFixture, *racedStreams) {
	t.Helper()
	streams := &racedStreams{}
	f := newMgmtFixture(t, func(d *HandlerDeps) {
		cas, ok := d.Transmitter.streams.(store.SSFStreamStoreCAS)
		if !ok {
			t.Fatalf("%T has no compare-and-swap", d.Transmitter.streams)
		}
		streams.SSFStreamStoreCAS = cas
		d.Transmitter.streams = streams
	})
	return f, streams
}

// TestMgmtUpdateKeepsAConcurrentStatusChange: a configuration change that
// read the stream before it was disabled must not enable it again.
func TestMgmtUpdateKeepsAConcurrentStatusChange(t *testing.T) {
	t.Parallel()
	f, streams := newRacedFixture(t)
	s := f.mgmtCreate(t, `{}`)
	streams.race = func() {
		w := f.do(t, mgmtScopeManage, http.MethodPost, mgmtStatusPath, `{"stream_id":"`+s.ID+`","status":"disabled"}`)
		if w.Code != http.StatusOK {
			t.Errorf("status change: %d %s", w.Code, w.Body)
		}
	}
	w := f.do(t, mgmtScopeManage, http.MethodPatch, mgmtStreamsPath, `{"stream_id":"`+s.ID+`","description":"renamed"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH: %d %s", w.Code, w.Body)
	}
	got, err := f.st.SSFStreams().Get(context.Background(), s.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Status != store.SSFStreamDisabled || got.Description != "renamed" {
		t.Errorf("stream = %s %q, want disabled and renamed", got.Status, got.Description)
	}
	// Two writes under one clock reading are still two versions.
	if !got.UpdatedAt.After(testNow) {
		t.Errorf("UpdatedAt = %v, want later than the frozen %v", got.UpdatedAt, testNow)
	}
}

// busyStreams loses every compare-and-swap.
type busyStreams struct {
	store.SSFStreamStore
	swaps int
}

func (s *busyStreams) CompareAndSwap(context.Context, *store.SSFStream, *store.SSFStream, *store.SSFEvent) error {
	s.swaps++
	return store.ErrConflict
}

func TestTransmitter_UpdateStreamGivesUpOnEndlessConflict(t *testing.T) {
	t.Parallel()
	st := newTestStores(t)
	tr := newTestTransmitter(t, testDeps(t, st, &recordingAudit{}))
	seedReceiver(t, st, "rp-a", "alice")
	s := seedStream(t, st, "rp-a", store.SSFStreamEnabled, store.SSFDeliveryPoll)
	busy := &busyStreams{SSFStreamStore: tr.streams}
	tr.streams = busy

	_, err := tr.UpdateStream(context.Background(), s, func(next *store.SSFStream) (*ControlFields, error) {
		next.Status = store.SSFStreamPaused
		return &ControlFields{Status: store.SSFStreamPaused}, nil
	})
	if !errors.Is(err, store.ErrConflict) || busy.swaps != updateAttempts {
		t.Fatalf("err = %v after %d swaps, want ErrConflict after %d", err, busy.swaps, updateAttempts)
	}
}
