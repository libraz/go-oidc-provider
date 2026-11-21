package op_test

import (
	"context"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// stepRedirectStub is an inert [op.Redirector]; construction never calls it.
type stepRedirectStub struct{}

func (stepRedirectStub) Type() op.FactorType { return "myorg.upstream" }
func (stepRedirectStub) AAL() op.AAL         { return op.AAL2 }
func (stepRedirectStub) AMR() string         { return "" }

func (stepRedirectStub) AuthorizeURL(context.Context, op.RedirectInput) (op.RedirectTarget, error) {
	return op.RedirectTarget{}, nil
}

func (stepRedirectStub) Callback(context.Context, op.CallbackInput) (interaction.Result, error) {
	return interaction.Result{}, nil
}

func validStepRedirect() op.StepRedirect {
	return op.StepRedirect{
		Redirector:   stepRedirectStub{},
		KindLabel:    "myorg.upstream",
		AllowedHosts: []string{"login.upstream.example"},
	}
}

func stepRedirectAlways(then op.Step) op.Rule {
	return op.Rule{When: func(op.LoginContext) bool { return true }, Then: then}
}

func newWithStepRedirectFlow(t *testing.T, flow op.LoginFlow) error {
	t.Helper()
	opts := append(validBaseOptsNoAuthn(t), op.WithLoginFlow(flow), op.WithAuthnLockoutStore(inmem.New().AuthnLockouts()))
	_, err := op.New(opts...)
	return err
}

// TestStepRedirectValidateAccepted pins the shapes op.New constructs.
func TestStepRedirectValidateAccepted(t *testing.T) {
	t.Parallel()

	withKind := func(kind op.StepKind) op.StepRedirect { s := validStepRedirect(); s.KindLabel = kind; return s }
	withHosts := func(hosts ...string) op.StepRedirect { s := validStepRedirect(); s.AllowedHosts = hosts; return s }
	counting := validStepRedirect()
	counting.CountFailures = true
	for _, tc := range []struct {
		name string
		flow op.LoginFlow
	}{
		{"primary", op.LoginFlow{Primary: validStepRedirect()}},
		{"rule", op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{stepRedirectAlways(validStepRedirect())}}},
		{"rule counting failures", op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{stepRedirectAlways(counting)}}},
		{"64-character kind", op.LoginFlow{Primary: withKind(op.StepKind("myorg." + strings.Repeat("a", 58)))}},
		{"kind with _ and -", op.LoginFlow{Primary: withKind("my_org.up-stream")}},
		{"host with port", op.LoginFlow{Primary: withHosts("login.upstream.example:8443", "idp.example")}},
		{"primary one-of", op.LoginFlow{Primary: op.StepOneOf{Steps: []op.Step{externalPrimary(), validStepRedirect()}}}},
		{"rule one-of counting failures", op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{
			stepRedirectAlways(op.StepOneOf{Steps: []op.Step{registrationTestStep("myorg.otp"), counting}}),
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := newWithStepRedirectFlow(t, tc.flow); err != nil {
				t.Fatalf("op.New: %v", err)
			}
		})
	}
}

// TestStepRedirectValidateRejected pins every StepRedirect declaration
// op.New refuses, by the configuration error it reports.
func TestStepRedirectValidateRejected(t *testing.T) {
	t.Parallel()

	withKind := func(kind op.StepKind) op.StepRedirect { s := validStepRedirect(); s.KindLabel = kind; return s }
	withHosts := func(hosts ...string) op.StepRedirect { s := validStepRedirect(); s.AllowedHosts = hosts; return s }
	nilRedirector := validStepRedirect()
	nilRedirector.Redirector = nil
	var typedNil *stepRedirectPtrStub
	typedNilRedirector := validStepRedirect()
	typedNilRedirector.Redirector = typedNil
	counting := validStepRedirect()
	counting.CountFailures = true
	primary := func(s op.Step) op.LoginFlow { return op.LoginFlow{Primary: s} }
	inRule := func(s op.Step) op.LoginFlow {
		return op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{stepRedirectAlways(s)}}
	}
	const kindRule = "KindLabel must be at most 64 characters"
	const hostRule = "must be a bare ASCII host"
	for _, tc := range []struct {
		name string
		flow op.LoginFlow
		want string
	}{
		{"nil Redirector at primary", primary(nilRedirector), "Redirector"},
		{"nil Redirector in a rule", inRule(nilRedirector), "Redirector"},
		{"typed-nil Redirector", inRule(typedNilRedirector), "Redirector"},
		{"nil Redirector in a one-of", inRule(op.StepOneOf{Steps: []op.Step{registrationTestStep("myorg.otp"), nilRedirector}}), "Redirector"},
		{"empty kind", primary(withKind("")), "KindLabel must not be empty"},
		{"kind without a dot", primary(withKind("upstream")), "KindLabel"},
		{"built-in kind", inRule(withKind(op.StepKindTOTP)), "built-in"},
		{"65-character kind", primary(withKind(op.StepKind("myorg." + strings.Repeat("a", 59)))), kindRule},
		{"kind with a slash", primary(withKind("myorg.up/stream")), kindRule},
		{"kind with a percent", primary(withKind("myorg.up%2fstream")), kindRule},
		{"kind with a space", primary(withKind("myorg.up stream")), kindRule},
		{"non-ASCII kind", primary(withKind("myorg.ü")), kindRule},
		{"kind in a rule one-of", inRule(op.StepOneOf{Steps: []op.Step{registrationTestStep("myorg.otp"), withKind("myorg.a/b")}}), kindRule},
		{"nil AllowedHosts", primary(withHosts()), "AllowedHosts must not be empty"},
		{"empty AllowedHosts", primary(withHosts([]string{}...)), "AllowedHosts must not be empty"},
		{"empty host entry", primary(withHosts("idp.example", "")), "AllowedHosts[1] " + hostRule},
		{"host with scheme", primary(withHosts("https://idp.example")), hostRule},
		{"host with path", primary(withHosts("idp.example/authorize")), hostRule},
		{"host with userinfo", primary(withHosts("user@idp.example")), hostRule},
		{"host with query", primary(withHosts("idp.example?x=1")), hostRule},
		{"non-ASCII host", primary(withHosts("idp.exämple")), hostRule},
		{"host with empty port", primary(withHosts("idp.example:")), hostRule},
		{"host with port 0", primary(withHosts("idp.example:0")), hostRule},
		{"host with port 65536", primary(withHosts("idp.example:65536")), hostRule},
		{"unbracketed IPv6 host", primary(withHosts("2001:db8::1")), hostRule},
		{"CountFailures at primary", primary(counting), "StepRedirect.CountFailures"},
		{"CountFailures in a primary one-of", primary(op.StepOneOf{Steps: []op.Step{externalPrimary(), counting}}), "StepRedirect.CountFailures"},
		{"registration", op.LoginFlow{Primary: externalPrimary(), Registration: validStepRedirect()}, "Registration must be an ExternalStep"},
		{"kind shared by primary and a rule", op.LoginFlow{Primary: validStepRedirect(), Rules: []op.Rule{stepRedirectAlways(validStepRedirect())}}, "myorg.upstream"},
		{"kind shared by two rules", op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{
			stepRedirectAlways(validStepRedirect()), stepRedirectAlways(validStepRedirect()),
		}}, "duplicate StepKind myorg.upstream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			compileRequireConfigError(t, newWithStepRedirectFlow(t, tc.flow), tc.want)
		})
	}
}

// stepRedirectPtrStub has pointer receivers that never dereference, so a
// typed-nil value is a Redirector the validator must still refuse.
type stepRedirectPtrStub struct{}

func (*stepRedirectPtrStub) Type() op.FactorType { return "myorg.upstream" }
func (*stepRedirectPtrStub) AAL() op.AAL         { return op.AAL2 }
func (*stepRedirectPtrStub) AMR() string         { return "" }

func (*stepRedirectPtrStub) AuthorizeURL(context.Context, op.RedirectInput) (op.RedirectTarget, error) {
	return op.RedirectTarget{}, nil
}

func (*stepRedirectPtrStub) Callback(context.Context, op.CallbackInput) (interaction.Result, error) {
	return interaction.Result{}, nil
}
