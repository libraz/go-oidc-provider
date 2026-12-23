package authn_test

import (
	"context"
	"errors"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/auditevent"
	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
)

// TestAuditActor_UnboundSubjectWithheld pins that a chain forced to
// re-authenticate does not attribute its failures to the previous
// session's user, while a subject the chooser bound is still named.
func TestAuditActor_UnboundSubjectWithheld(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		chooserBound bool
		want         string
	}{
		{name: "entry session"},
		{name: "account chooser", chooserBound: true, want: "user-1"},
	} {
		state := initialState()
		state.Subject = "user-1"
		state.ReauthRequired = true
		state.ChooserBoundSubject = tc.chooserBound

		t.Run(tc.name+"/failed attempt", func(t *testing.T) {
			t.Parallel()

			o, emitter := auditActorOrchestrator(t, failingAuthenticator(op.FactorPassword, op.AAL1, "pwd"))
			st, step, err := o.Tick(context.Background(), state, authn.Input{Now: fakeNow()})
			if err != nil {
				t.Fatalf("first Tick: %v", err)
			}
			if _, _, err := submitValues(o, st, step.Prompt, map[string]string{"password": "wrong"}); err != nil {
				t.Fatalf("second Tick: %v", err)
			}
			assertAuditActor(t, emitter, auditevent.AuditLoginFailed, tc.want)
		})

		t.Run(tc.name+"/begin failure", func(t *testing.T) {
			t.Parallel()

			down := errors.New("backend down")
			pw := failingAuthenticator(op.FactorPassword, op.AAL1, "pwd")
			pw.beginFn = func(context.Context, op.BeginInput) (interaction.Step, error) {
				return interaction.Step{}, down
			}
			o, emitter := auditActorOrchestrator(t, pw)
			if _, _, err := o.Tick(context.Background(), state, authn.Input{Now: fakeNow()}); !errors.Is(err, down) {
				t.Fatalf("Tick err = %v, want the Begin error", err)
			}
			assertAuditActor(t, emitter, auditevent.AuditLoginStepBeginFailed, tc.want)
		})
	}
}

// TestAuditActor_StandingEntrySessionNamed pins that a step-up on a
// session that serves the request names that session's user.
func TestAuditActor_StandingEntrySessionNamed(t *testing.T) {
	t.Parallel()

	o, emitter := auditActorOrchestrator(t,
		successAuth(op.FactorPassword, op.AAL1, "pwd", "user-1"),
		failingAuthenticator(op.FactorTOTP, op.AAL2, "otp"),
	)
	st, step, err := o.Tick(context.Background(), reusedState(op.AAL1, "pwd"), authn.Input{Now: fakeNow()})
	if err != nil {
		t.Fatalf("first Tick: %v", err)
	}
	if _, _, err := submitValues(o, st, step.Prompt, map[string]string{"code": "000000"}); err != nil {
		t.Fatalf("second Tick: %v", err)
	}
	assertAuditActor(t, emitter, auditevent.AuditMFAFailed, "user-1")
}

func auditActorOrchestrator(t *testing.T, auths ...op.Authenticator) (*authn.Orchestrator, *recordingAuditEmitter) {
	t.Helper()
	emitter := &recordingAuditEmitter{}
	o, err := authn.New(authn.Config{LoginFlow: chainFlow(t, auths...), AuditEmitter: emitter, StateRefSigner: newSigner(t)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return o, emitter
}

func assertAuditActor(t *testing.T, emitter *recordingAuditEmitter, name auditevent.Name, want string) {
	t.Helper()
	events := emitter.snapshot()
	if len(events) != 1 || events[0].Name != string(name) {
		t.Fatalf("audit events = %s, want one %s", describeAuditEvents(events), name)
	}
	if events[0].ActorID != want {
		t.Errorf("%s ActorID = %q, want %q", name, events[0].ActorID, want)
	}
}
