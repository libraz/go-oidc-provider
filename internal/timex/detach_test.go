package timex_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/timex"
)

func TestDetach_OutlivesItsParentAndEnds(t *testing.T) {
	t.Parallel()
	type key struct{}
	parent, leave := context.WithCancel(context.WithValue(t.Context(), key{}, "request-1"))
	leave()
	ctx, cancel := timex.Detach(parent, time.Minute)
	if err := ctx.Err(); err != nil {
		t.Errorf("Err = %v after the parent ended, want nil", err)
	}
	if got := ctx.Value(key{}); got != "request-1" {
		t.Errorf("Value = %v, want the parent's", got)
	}
	if end, ok := ctx.Deadline(); !ok || time.Until(end) > time.Minute {
		t.Errorf("Deadline = %v, %v, want one within a minute", end, ok)
	}
	cancel()
	if ctx.Err() == nil {
		t.Error("cancel did not end the context")
	}
}

// waitNow asks for the state of d without waiting for it to change.
func waitNow(t *testing.T, d *timex.Detached) error {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return d.Wait(ctx)
}

func TestDetached_WaitsForItsOwnSections(t *testing.T) {
	t.Parallel()
	var one, two timex.Detached
	if err := waitNow(t, &one); err != nil {
		t.Fatalf("Wait with no section = %v, want nil", err)
	}
	request, leave := context.WithCancel(one.Track(t.Context()))
	leave()
	outer, endOuter := timex.Detach(request, time.Minute)
	_, endInner := timex.Detach(outer, time.Minute)
	endOuter()
	endOuter()
	if err := waitNow(t, &one); !errors.Is(err, context.Canceled) {
		t.Errorf("Wait with a nested section open = %v, want the context's error", err)
	}
	if err := waitNow(t, &two); err != nil {
		t.Errorf("Wait of another tracker = %v, want nil", err)
	}
	endInner()
	if err := waitNow(t, &one); err != nil {
		t.Errorf("Wait after the last section = %v, want nil", err)
	}
}

// TestDetached_CountsASectionPastItsLimit keeps a section open whose context
// has ended: the store call in it may still run.
func TestDetached_CountsASectionPastItsLimit(t *testing.T) {
	t.Parallel()
	var d timex.Detached
	ctx, end := timex.Detach(d.Track(t.Context()), time.Nanosecond)
	<-ctx.Done()
	if err := waitNow(t, &d); err == nil {
		t.Error("Wait = nil while the section is open")
	}
	end()
	if err := waitNow(t, &d); err != nil {
		t.Errorf("Wait = %v, want nil", err)
	}
}

func TestDetached_WaitsForSectionsThatStartMeanwhile(t *testing.T) {
	t.Parallel()
	var d timex.Detached
	ctx := d.Track(t.Context())
	_, endFirst := timex.Detach(ctx, time.Minute)
	waited := make(chan error, 1)
	go func() { waited <- d.Wait(context.Background()) }()
	_, endSecond := timex.Detach(ctx, time.Minute)
	endFirst()
	select {
	case err := <-waited:
		t.Fatalf("Wait = %v while the second section is open", err)
	case <-time.After(20 * time.Millisecond):
	}
	endSecond()
	if err := <-waited; err != nil {
		t.Errorf("Wait = %v, want nil", err)
	}
}

func TestDetached_ConcurrentUse(t *testing.T) {
	t.Parallel()
	var d timex.Detached
	ctx := d.Track(t.Context())
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			for range 100 {
				_, end := timex.Detach(ctx, time.Minute)
				end()
				_ = d.Wait(ctx)
			}
		})
	}
	wg.Wait()
	if err := waitNow(t, &d); err != nil {
		t.Errorf("Wait = %v, want nil", err)
	}
}

func TestUntracked_IsNotWaitedFor(t *testing.T) {
	t.Parallel()
	var d timex.Detached
	ctx, end := timex.Detach(timex.Untracked(d.Track(t.Context())), time.Minute)
	defer end()
	if ctx.Err() != nil {
		t.Errorf("Err = %v, want nil", ctx.Err())
	}
	if err := waitNow(t, &d); err != nil {
		t.Errorf("Wait = %v, want nil", err)
	}
}
