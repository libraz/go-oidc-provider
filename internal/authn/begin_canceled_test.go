package authn_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
)

// TestStepBegin_CancellationIsReportedWhileTheCallerWaits ends an enrolment
// probe with a cancellation. A request the user gave up on is no failure of
// the step; a store that cancels itself is.
func TestStepBegin_CancellationIsReportedWhileTheCallerWaits(t *testing.T) {
	t.Parallel()

	for name, left := range map[string]bool{"caller left": true, "caller waits": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newOneOfFixture(t, false, 2, authn.UnenrolledSkip)
			f.inner[1].err = context.Canceled
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			st, step, err := f.o.Tick(ctx, initialState(), authn.Input{Now: fakeNow()})
			if err != nil || step.Prompt == nil {
				t.Fatalf("primary Tick = %+v, %v; want the password prompt", step, err)
			}
			if left {
				cancel()
			}
			if _, _, err = f.o.Tick(ctx, st, submission(step.Prompt, map[string]string{"password": "x"})); !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want the cancellation", err)
			}
			if left {
				if got := stepBeginFailedEvents(f.emitter.snapshot()); len(got) != 0 {
					t.Errorf("events = %+v, want none", got)
				}
				return
			}
			assertBeginFailed(t, f.emitter.snapshot(), oneOfPostKind, "error")
		})
	}
}
