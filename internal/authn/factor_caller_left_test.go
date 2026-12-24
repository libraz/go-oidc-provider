package authn_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// TestContinue_CallerLeftIsNoFactorFault submits to a factor whose store read
// ends with the request. That is no fault of the store and writes no line. The
// same error for a caller that is still there is one, and so is a store that
// failed for a reason of its own while the caller left.
func TestContinue_CallerLeftIsNoFactorFault(t *testing.T) {
	t.Parallel()

	refused := errors.New("connection refused")
	for name, tc := range map[string]struct {
		left  bool
		err   error
		lines int
	}{
		"caller left":                   {left: true, err: context.Canceled},
		"caller stays":                  {err: context.Canceled, lines: 1},
		"store fault, caller left":      {left: true, err: refused, lines: 1},
		"store time limit, caller left": {left: true, err: context.DeadlineExceeded, lines: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			factor := faultingAuthenticator(op.FactorPassword, op.AAL1, "pwd", nil)
			factor.continueFn = func(context.Context, op.ContinueInput) (interaction.Step, error) {
				if tc.left {
					cancel()
				}
				return interaction.Step{}, fmt.Errorf("lookup user: %w", tc.err)
			}
			var log bytes.Buffer
			o, err := authn.New(authn.Config{
				LoginFlow:      chainFlow(t, factor),
				Logger:         slog.New(slog.NewTextHandler(&log, nil)),
				StateRefSigner: newSigner(t),
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			st, step, err := o.Tick(ctx, initialState(), authn.Input{Now: fakeNow()})
			if err != nil {
				t.Fatalf("prompt Tick: %v", err)
			}
			log.Reset()
			_, _, err = o.Tick(ctx, st, authn.Input{
				Submission: &interaction.FormSubmission{StateRef: step.Prompt.StateRef, Values: map[string]string{"password": "x"}},
				Now:        fakeNow(),
			})
			if !errors.Is(err, tc.err) {
				t.Fatalf("submission Tick = %v, want %v", err, tc.err)
			}
			if got := strings.Count(log.String(), "level=ERROR"); got != tc.lines {
				t.Errorf("%d ERROR lines, want %d: %s", got, tc.lines, log.String())
			}
		})
	}
}
