package authn_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
)

// tickWithRisk runs the first Tick of a password flow under an assessor
// answering out, and returns the log it produced.
func tickWithRisk(t *testing.T, st authn.State, out op.RiskOutcome) (string, error) {
	t.Helper()
	flow, err := authn.CompileLoginFlow(authn.LoginFlowSpec{
		Primary: passwordStep(),
		Risk:    &stubRisk{assess: func(context.Context, op.RiskInput) (op.RiskOutcome, error) { return out, nil }},
	})
	if err != nil {
		t.Fatalf("CompileLoginFlow: %v", err)
	}
	var buf bytes.Buffer
	o, err := authn.New(authn.Config{
		LoginFlow:      flow,
		Logger:         slog.New(slog.NewTextHandler(&buf, nil)),
		StateRefSigner: newSigner(t),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, _, err = o.Tick(context.Background(), st, authn.Input{Now: fakeNow()})
	return buf.String(), err
}

// TestRiskReason_ReachesTheLog pins that the assessor's reason is logged
// with the subject and client for a verdict that changes the chain.
func TestRiskReason_ReachesTheLog(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		decision op.RiskDecision
		wantErr  error
	}{
		{name: "deny", decision: op.RiskDeny, wantErr: authn.ErrRiskDenied},
		{name: "require", decision: op.RiskRequire},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			log, err := tickWithRisk(t, reusedState(op.AAL1, "pwd"), op.RiskOutcome{Decision: tc.decision, Reason: "anomaly.test"})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Tick err = %v, want %v", err, tc.wantErr)
			}
			for _, want := range []string{"reason=anomaly.test", "subject=user-1", "client_id=client-test"} {
				if !strings.Contains(log, want) {
					t.Errorf("log = %q, want it to carry %s", log, want)
				}
			}
		})
	}
}

// TestRiskDecision_UnknownDenies pins that a decision outside the declared
// set ends the attempt instead of reading as an allow.
func TestRiskDecision_UnknownDenies(t *testing.T) {
	t.Parallel()

	log, err := tickWithRisk(t, initialState(), op.RiskOutcome{Decision: op.RiskDecision(99)})
	if !errors.Is(err, authn.ErrRiskDenied) {
		t.Fatalf("Tick err = %v, want ErrRiskDenied", err)
	}
	if !strings.Contains(log, "level=ERROR") || !strings.Contains(log, "decision=99") {
		t.Errorf("log = %q, want an error naming the decision", log)
	}
}
