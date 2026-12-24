package authn_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	opaudit "github.com/libraz/go-oidc-provider/internal/audit"
	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// TestContinue_FactorFaultLog submits to a factor that reaches no verdict. A
// store fault is an ERROR line, an abort a WARN one, and the event of the
// answer that carries the same cause adds no second line.
func TestContinue_FactorFaultLog(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		err   error
		level string
	}{
		"store fault": {err: errors.New("connection refused"), level: "level=ERROR"},
		"abort":       {err: fmt.Errorf("code field is missing: %w", authn.ErrFactorAbort), level: "level=WARN"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var log bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&log, nil))
			o, err := authn.New(authn.Config{
				LoginFlow:      chainFlow(t, faultingAuthenticator(op.FactorPassword, op.AAL1, "pwd", tc.err)),
				Logger:         logger,
				StateRefSigner: newSigner(t),
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			st, step, err := o.Tick(t.Context(), initialState(), authn.Input{Now: fakeNow()})
			if err != nil {
				t.Fatalf("prompt Tick: %v", err)
			}
			log.Reset()
			_, _, err = o.Tick(t.Context(), st, authn.Input{
				Submission: &interaction.FormSubmission{StateRef: step.Prompt.StateRef, Values: map[string]string{"password": "x"}},
				Now:        fakeNow(),
			})
			if !errors.Is(err, tc.err) {
				t.Fatalf("submission Tick = %v, want %v", err, tc.err)
			}
			opaudit.LogCause(logger, nil).Emit(context.Background(), opaudit.Event{
				Name: "endpoint.server_error", Level: opaudit.LevelError, Cause: err,
			})
			out := log.String()
			if strings.Count(out, "\n") != 1 || !strings.Contains(out, tc.level) || !strings.Contains(out, tc.err.Error()) {
				t.Errorf("log = %q, want one %s line with the cause", out, tc.level)
			}
		})
	}
}
