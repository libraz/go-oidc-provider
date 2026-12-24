package op_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
)

type panickingDecider struct{}

func (panickingDecider) Decide(context.Context, op.LoginContext) op.Decision { //nolint:ireturn // the signature of op.Decider.
	panic("phone +81-90-1234")
}

type panickingObserver struct{}

func (panickingObserver) Observe(context.Context, op.LoginAttempt) { panic("phone +81-90-1234") }

// TestLoginFlow_ReportsToTheOperationalLog: the OP goes on when code of the
// embedder panics during a sign-in, so the log is the only sign of the fault.
func TestLoginFlow_ReportsToTheOperationalLog(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		flow  func(*ucFixture, *op.LoginFlow)
		opts  []op.Option
		place string
	}{
		"rule": {
			flow: func(f *ucFixture, flow *op.LoginFlow) {
				flow.Rules = []op.Rule{op.RuleWhen(func(op.LoginContext) bool { panic("phone +81-90-1234") }, f.totpStep())}
			},
			place: "TestLoginFlow_ReportsToTheOperationalLog",
		},
		"decider": {
			flow:  func(_ *ucFixture, flow *op.LoginFlow) { flow.Decider = panickingDecider{} },
			place: "panickingDecider.Decide",
		},
		"observer": {
			flow:  func(*ucFixture, *op.LoginFlow) {},
			opts:  []op.Option{op.WithLoginAttemptObserver(panickingObserver{})},
			place: "panickingObserver.Observe",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var operational bytes.Buffer
			opts := append([]op.Option{op.WithLogger(slog.New(slog.NewTextHandler(&operational, nil)))}, tc.opts...)
			f := newUCFixture(t, ucJSONDriver, func(f *ucFixture) op.LoginFlow {
				flow := op.LoginFlow{Primary: f.passwordStep()}
				tc.flow(f, &flow)
				return flow
			}, opts...)
			f.seedArgonUser()
			f.enrollTOTP()

			resp := f.post(f.open(ucClient), ucCredentials())
			defer resp.Body.Close()
			log := operational.String()
			for _, want := range []string{"panic_type=string", tc.place} {
				if !strings.Contains(log, want) {
					t.Errorf("operational log = %q, want %q in it", log, want)
				}
			}
			if strings.Contains(log, "+81-90-1234") {
				t.Errorf("operational log = %q, want nothing of the panic value", log)
			}
		})
	}
}
