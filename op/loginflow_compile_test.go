package op_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// stubMailer is the [op.EmailDelivery] used in the step-wiring tests.
// The Send hook is a no-op: the tests exercise the builder path
// (construction + dependency-presence checks), not the delivery
// behaviour.
type stubMailer struct{}

func (stubMailer) Send(_ context.Context, _, _ string) error { return nil }

// stubCaptchaVerifier is the [op.CaptchaVerifier] used in the step-
// wiring tests. Verify always succeeds; the builder path that the
// tests cover does not run the verifier.
type stubCaptchaVerifier struct{}

func (stubCaptchaVerifier) Verify(_ context.Context, _ op.CaptchaInput) error { return nil }

// TestProjectStepToFlow_BuiltinSteps_BuildSuccessfully covers the
// happy path for every built-in [op.Step]: PrimaryPasskey, StepTOTP,
// StepEmailOTP, StepRecoveryCode and StepCaptcha. The test runs each
// Step through op.New (which invokes projectStepToFlow internally) and
// asserts the construction succeeds.
//
// PrimaryPassword builds through its own fixture elsewhere because it
// needs a seeded credential store; the point of this test is that no
// built-in Step falls through to authn.ErrBuiltinStepNotWired, which
// is reserved for a Step shape the projector does not recognise.
func TestProjectStepToFlow_BuiltinSteps_BuildSuccessfully(t *testing.T) {
	t.Parallel()

	type buildCase struct {
		name string
		flow func(st *inmem.Store) op.LoginFlow
	}
	totpKey := bytes32("totp-encryption-key-32-bytes-aaa")
	cases := []buildCase{
		{
			name: "PrimaryPasskey",
			flow: func(st *inmem.Store) op.LoginFlow {
				return flowWithRule(op.PrimaryPasskey{
					Store:         st.Passkeys(),
					RPID:          "id.example.com",
					RPDisplayName: "Example",
					RPOrigins:     []string{"https://id.example.com"},
				})
			},
		},
		{
			name: "StepTOTP",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{
					Primary: externalPrimary(),
					Rules: []op.Rule{{
						When: func(op.LoginContext) bool { return true },
						Then: op.StepTOTP{Store: st.TOTPs(), EncryptionKey: totpKey},
					}},
				}
			},
		},
		{
			name: "StepEmailOTP",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{
					Primary: externalPrimary(),
					Rules: []op.Rule{{
						When: func(op.LoginContext) bool { return true },
						Then: op.StepEmailOTP{
							Store:  st.EmailOTPs(),
							Sender: stubMailer{},
							Users:  st.Users(),
						},
					}},
				}
			},
		},
		{
			name: "StepRecoveryCode",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{
					Primary: externalPrimary(),
					Rules: []op.Rule{{
						When: func(op.LoginContext) bool { return true },
						Then: op.StepRecoveryCode{Store: st.RecoveryCodes()},
					}},
				}
			},
		},
		{
			name: "StepCaptcha",
			flow: func(_ *inmem.Store) op.LoginFlow {
				return op.LoginFlow{
					Primary: externalPrimary(),
					Rules: []op.Rule{{
						When: func(op.LoginContext) bool { return true },
						Then: op.StepCaptcha{Verifier: stubCaptchaVerifier{}},
					}},
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			opts := append(validBaseOptsWithStoreNoAuthn(t, st), op.WithLoginFlow(tc.flow(st)),
				// The passkey cases need a UI that can run the WebAuthn ceremony.
				op.WithUI(op.SPAUI{LoginMount: "/login"}))
			if _, err := op.New(opts...); err != nil {
				t.Fatalf("op.New for %s: unexpected error: %v", tc.name, err)
			}
		})
	}
}

// TestProjectStepToFlow_BuiltinSteps_RejectMissingDeps covers the
// negative path: each builder MUST return a typed *op.Error pointing
// at the offending Step when a required dependency is nil. The
// fixture intentionally constructs each Step with one missing field;
// the test asserts the error chain carries the field-level message
// (so a misconfiguration is actionable from the op.New return alone).
func TestProjectStepToFlow_BuiltinSteps_RejectMissingDeps(t *testing.T) {
	t.Parallel()

	type rejectCase struct {
		name       string
		buildFlow  func(st *inmem.Store) op.LoginFlow
		wantSubstr string
	}
	totpKey := bytes32("totp-encryption-key-32-bytes-aaa")
	cases := []rejectCase{
		{
			name: "PrimaryPasskey/nil-store",
			buildFlow: func(*inmem.Store) op.LoginFlow {
				return flowWithRule(op.PrimaryPasskey{
					RPID:          "x",
					RPDisplayName: "x",
					RPOrigins:     []string{"https://x"},
				})
			},
			wantSubstr: "PrimaryPasskey.Store is nil",
		},
		{
			name: "PrimaryPasskey/empty-RPID",
			buildFlow: func(st *inmem.Store) op.LoginFlow {
				return flowWithRule(op.PrimaryPasskey{
					Store:         st.Passkeys(),
					RPDisplayName: "x",
					RPOrigins:     []string{"https://x"},
				})
			},
			wantSubstr: "RPID is required",
		},
		{
			name: "StepTOTP/nil-store",
			buildFlow: func(_ *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{{
					When: func(op.LoginContext) bool { return true },
					Then: op.StepTOTP{EncryptionKey: totpKey},
				}}}
			},
			wantSubstr: "StepTOTP.Store is nil",
		},
		{
			name: "StepTOTP/missing-key",
			buildFlow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{{
					When: func(op.LoginContext) bool { return true },
					Then: op.StepTOTP{Store: st.TOTPs()},
				}}}
			},
			wantSubstr: "StepTOTP.EncryptionKey is required (or configure WithMFAEncryptionKeys at the Provider level)",
		},
		{
			name: "StepEmailOTP/nil-mailer",
			buildFlow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{{
					When: func(op.LoginContext) bool { return true },
					Then: op.StepEmailOTP{Store: st.EmailOTPs(), Users: st.Users()},
				}}}
			},
			wantSubstr: "StepEmailOTP.Sender is nil",
		},
		{
			name: "StepEmailOTP/nil-users",
			buildFlow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{{
					When: func(op.LoginContext) bool { return true },
					Then: op.StepEmailOTP{Store: st.EmailOTPs(), Sender: stubMailer{}},
				}}}
			},
			wantSubstr: "StepEmailOTP.Users is nil",
		},
		{
			name: "StepRecoveryCode/nil-store",
			buildFlow: func(*inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{{
					When: func(op.LoginContext) bool { return true },
					Then: op.StepRecoveryCode{},
				}}}
			},
			wantSubstr: "StepRecoveryCode.Store is nil",
		},
		{
			name: "StepCaptcha/nil-verifier",
			buildFlow: func(*inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{{
					When: func(op.LoginContext) bool { return true },
					Then: op.StepCaptcha{},
				}}}
			},
			wantSubstr: "StepCaptcha.Verifier is nil",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			opts := append(validBaseOptsWithStoreNoAuthn(t, st), op.WithLoginFlow(tc.buildFlow(st)),
				// The passkey cases need a UI that can run the WebAuthn ceremony.
				op.WithUI(op.SPAUI{LoginMount: "/login"}))
			_, err := op.New(opts...)
			if err == nil {
				t.Fatalf("op.New: expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("op.New: error %q does not contain %q", err.Error(), tc.wantSubstr)
			}
			var typed *op.Error
			if !errors.As(err, &typed) {
				t.Fatalf("op.New: expected *op.Error, got %T", err)
			}
			if typed.Code != "configuration_error" {
				t.Fatalf("op.Error.Code = %q, want %q", typed.Code, "configuration_error")
			}
		})
	}
}

// TestProjectStepToFlow_PrimaryPassword_BuildsSuccessfully pins the
// PrimaryPassword wiring lands cleanly when the store dependency is
// supplied. Begin / Continue ceremony semantics are covered by
// internal/authn/password's own tests; this case only asserts the
// op.New compile path accepts the configuration.
func TestProjectStepToFlow_PrimaryPassword_BuildsSuccessfully(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	flow := op.LoginFlow{Primary: op.PrimaryPassword{Store: st.UserPasswords()}}
	opts := append(validBaseOptsWithStoreNoAuthn(t, st), op.WithLoginFlow(flow))
	if _, err := op.New(opts...); err != nil {
		t.Fatalf("op.New: unexpected error: %v", err)
	}
}

// TestProjectStepToFlow_PrimaryPassword_RejectsNilStore mirrors the
// other built-in Steps' nil-dependency cases: the builder MUST return
// a typed *op.Error pointing at the offending Step when Store is nil.
func TestProjectStepToFlow_PrimaryPassword_RejectsNilStore(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	flow := op.LoginFlow{Primary: op.PrimaryPassword{}}
	opts := append(validBaseOptsWithStoreNoAuthn(t, st), op.WithLoginFlow(flow))
	_, err := op.New(opts...)
	if err == nil {
		t.Fatalf("op.New: expected error, got nil")
	}
	if !strings.Contains(err.Error(), "PrimaryPassword.Store is nil") {
		t.Fatalf("op.New: error %q does not contain field-level message", err.Error())
	}
	var typed *op.Error
	if !errors.As(err, &typed) {
		t.Fatalf("op.New: expected *op.Error, got %T", err)
	}
	if typed.Code != "configuration_error" {
		t.Fatalf("op.Error.Code = %q, want %q", typed.Code, "configuration_error")
	}
}

// TestNew_RejectsSubjectBoundStepAsPrimary pins that a LoginFlow whose
// Primary is a built-in step that asserts for a known subject fails
// construction. Primary binds the subject on a fresh login, so such a
// flow would answer every first login with a server error. A passkey is
// allowed there under its own rule; see TestCompile_PrimaryPasskeyRequiresUV.
func TestNew_RejectsSubjectBoundStepAsPrimary(t *testing.T) {
	t.Parallel()
	totpKey := bytes32("totp-encryption-key-32-bytes-aaa")
	cases := map[string]func(st *inmem.Store) op.Step{
		"StepTOTP": func(st *inmem.Store) op.Step {
			return op.StepTOTP{Store: st.TOTPs(), EncryptionKey: totpKey}
		},
		"StepEmailOTP": func(st *inmem.Store) op.Step {
			return op.StepEmailOTP{Store: st.EmailOTPs(), Sender: stubMailer{}, Users: st.Users()}
		},
		"StepRecoveryCode": func(st *inmem.Store) op.Step {
			return op.StepRecoveryCode{Store: st.RecoveryCodes()}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			flow := op.LoginFlow{Primary: build(st)}
			_, err := op.New(append(validBaseOptsWithStoreNoAuthn(t, st), op.WithLoginFlow(flow))...)
			var typed *op.Error
			if !errors.As(err, &typed) || typed.Code != "configuration_error" {
				t.Fatalf("op.New: err = %v, want a configuration_error", err)
			}
			if !strings.Contains(err.Error(), "Primary must not be "+name) {
				t.Fatalf("op.New: error %q does not name the Primary placement", err.Error())
			}
		})
	}
}

// compilePasskeyStep returns a PrimaryPasskey over st whose
// RequireUserVerification is uv.
func compilePasskeyStep(st *inmem.Store, uv bool) op.PrimaryPasskey {
	return op.PrimaryPasskey{
		Store:                   st.Passkeys(),
		RPID:                    "id.example.com",
		RPDisplayName:           "Example",
		RPOrigins:               []string{"https://id.example.com"},
		RequireUserVerification: uv,
	}
}

// compileNew runs op.New over flow with a UI that can run a passkey
// ceremony, so only the flow decides the outcome.
func compileNew(t *testing.T, st *inmem.Store, flow op.LoginFlow) error {
	t.Helper()
	opts := append(validBaseOptsWithStoreNoAuthn(t, st), op.WithLoginFlow(flow),
		op.WithUI(op.SPAUI{LoginMount: "/login"}))
	_, err := op.New(opts...)
	return err
}

// compileRequireConfigError asserts err is a configuration_error whose
// message contains want.
func compileRequireConfigError(t *testing.T, err error, want string) {
	t.Helper()
	var typed *op.Error
	if !errors.As(err, &typed) || typed.Code != "configuration_error" {
		t.Fatalf("op.New: err = %v, want a configuration_error", err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("op.New: error %q does not contain %q", err.Error(), want)
	}
}

// TestCompile_PrimaryPasskeyRequiresUV pins that a passkey standing first
// — as Primary or inside a StepOneOf there — must require user
// verification, while a passkey in a rule keeps its own choice.
func TestCompile_PrimaryPasskeyRequiresUV(t *testing.T) {
	t.Parallel()
	const want = "a passkey that stands alone must verify the user"
	cases := []struct {
		name    string
		flow    func(st *inmem.Store) op.LoginFlow
		wantErr bool
	}{
		{
			name:    "primary without UV",
			flow:    func(st *inmem.Store) op.LoginFlow { return op.LoginFlow{Primary: compilePasskeyStep(st, false)} },
			wantErr: true,
		},
		{
			name: "primary one-of without UV",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: op.StepOneOf{Steps: []op.Step{
					op.PrimaryPassword{Store: st.UserPasswords()}, compilePasskeyStep(st, false),
				}}}
			},
			wantErr: true,
		},
		{
			name: "primary with UV",
			flow: func(st *inmem.Store) op.LoginFlow { return op.LoginFlow{Primary: compilePasskeyStep(st, true)} },
		},
		{
			name: "primary one-of with UV",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: op.StepOneOf{Steps: []op.Step{
					op.PrimaryPassword{Store: st.UserPasswords()}, compilePasskeyStep(st, true),
				}}}
			},
		},
		{
			name: "rule without UV",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{
					Primary: op.PrimaryPassword{Store: st.UserPasswords()},
					Rules:   []op.Rule{op.RuleAlways(compilePasskeyStep(st, false))},
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			err := compileNew(t, st, tc.flow(st))
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("op.New: %v", err)
				}
				return
			}
			compileRequireConfigError(t, err, want)
		})
	}
}

// TestCompile_CountFailuresOnPrimaryRejected pins that CountFailures is
// refused where no subject is bound yet to count against, and accepted
// after Primary.
func TestCompile_CountFailuresOnPrimaryRejected(t *testing.T) {
	t.Parallel()
	const want = "ExternalStep.CountFailures needs a bound subject"
	counted := op.ExternalStep{Authenticator: stubExternalAuthenticator{}, KindLabel: "test.counted", CountFailures: true}
	cases := []struct {
		name    string
		flow    func(st *inmem.Store) op.LoginFlow
		wantErr bool
	}{
		{
			name:    "primary",
			flow:    func(*inmem.Store) op.LoginFlow { return op.LoginFlow{Primary: counted} },
			wantErr: true,
		},
		{
			name: "primary one-of",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: op.StepOneOf{Steps: []op.Step{op.PrimaryPassword{Store: st.UserPasswords()}, counted}}}
			},
			wantErr: true,
		},
		{
			name: "rule",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: op.PrimaryPassword{Store: st.UserPasswords()}, Rules: []op.Rule{op.RuleAlways(counted)}}
			},
		},
		{
			name: "rule one-of",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{
					Primary: op.PrimaryPassword{Store: st.UserPasswords()},
					Rules:   []op.Rule{op.RuleAlways(op.StepOneOf{Steps: []op.Step{counted}})},
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			err := compileNew(t, st, tc.flow(st))
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("op.New: %v", err)
				}
				return
			}
			compileRequireConfigError(t, err, want)
		})
	}
}

// TestCompile_StepOneOf_EdgeRows walks the construction-time edge rows of
// StepOneOf: what op.New refuses and the shapes it accepts.
func TestCompile_StepOneOf_EdgeRows(t *testing.T) {
	t.Parallel()
	totpKey := bytes32("totp-encryption-key-32-bytes-aaa")
	totp := func(st *inmem.Store) op.Step { return op.StepTOTP{Store: st.TOTPs(), EncryptionKey: totpKey} }
	password := func(st *inmem.Store) op.Step { return op.PrimaryPassword{Store: st.UserPasswords()} }
	afterPassword := func(st *inmem.Store, rules ...op.Rule) op.LoginFlow {
		return op.LoginFlow{Primary: password(st), Rules: rules}
	}
	other := op.ExternalStep{Authenticator: stubExternalAuthenticator{}, KindLabel: "test.other"}
	cases := []struct {
		name string
		flow func(st *inmem.Store) op.LoginFlow
		want string // empty: op.New succeeds
	}{
		{
			name: "nil steps",
			flow: func(st *inmem.Store) op.LoginFlow { return afterPassword(st, op.RuleAlways(op.StepOneOf{})) },
			want: "StepOneOf.Steps must not be empty",
		},
		{
			name: "empty steps",
			flow: func(st *inmem.Store) op.LoginFlow {
				return afterPassword(st, op.RuleAlways(op.StepOneOf{Steps: []op.Step{}}))
			},
			want: "StepOneOf.Steps must not be empty",
		},
		{
			name: "nil element",
			flow: func(st *inmem.Store) op.LoginFlow {
				return afterPassword(st, op.RuleAlways(op.StepOneOf{Steps: []op.Step{totp(st), nil}}))
			},
			want: "StepOneOf.Steps[1] is nil",
		},
		{
			name: "nested one-of",
			flow: func(st *inmem.Store) op.LoginFlow {
				return afterPassword(st, op.RuleAlways(op.StepOneOf{Steps: []op.Step{
					totp(st), op.StepOneOf{Steps: []op.Step{other}},
				}}))
			},
			want: "must not be a one-of step",
		},
		{
			name: "captcha element",
			flow: func(st *inmem.Store) op.LoginFlow {
				return afterPassword(st, op.RuleAlways(op.StepOneOf{Steps: []op.Step{
					totp(st), op.StepCaptcha{Verifier: stubCaptchaVerifier{}},
				}}))
			},
			want: "must not be a captcha step",
		},
		{
			name: "kind duplicated by another rule",
			flow: func(st *inmem.Store) op.LoginFlow {
				return afterPassword(st, op.RuleAlways(totp(st)), op.RuleAlways(op.StepOneOf{Steps: []op.Step{totp(st), other}}))
			},
			want: "duplicate StepKind",
		},
		{
			name: "policy above range",
			flow: func(st *inmem.Store) op.LoginFlow {
				return afterPassword(st, op.RuleAlways(op.StepOneOf{Steps: []op.Step{totp(st)}, IfNoneEnrolled: op.UnenrolledPolicy(2)}))
			},
			want: "is not a declared policy",
		},
		{
			name: "negative policy",
			flow: func(st *inmem.Store) op.LoginFlow {
				return afterPassword(st, op.RuleAlways(op.StepOneOf{Steps: []op.Step{totp(st)}, IfNoneEnrolled: op.UnenrolledPolicy(-1)}))
			},
			want: "is not a declared policy",
		},
		{
			name: "external element with a bare kind",
			flow: func(st *inmem.Store) op.LoginFlow {
				bare := op.ExternalStep{Authenticator: stubExternalAuthenticator{}, KindLabel: "bare"}
				return afterPassword(st, op.RuleAlways(op.StepOneOf{Steps: []op.Step{totp(st), bare}}))
			},
			want: "dotted prefix",
		},
		{
			name: "skip at primary",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: op.StepOneOf{Steps: []op.Step{password(st), other}, IfNoneEnrolled: op.UnenrolledSkip}}
			},
			want: "must not use UnenrolledSkip",
		},
		{
			name: "subject-bound element at primary",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: op.StepOneOf{Steps: []op.Step{password(st), totp(st)}}}
			},
			want: "Primary.StepOneOf.Steps[1] must not be StepTOTP",
		},
		{
			name: "captcha element at primary",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: op.StepOneOf{Steps: []op.Step{password(st), op.StepCaptcha{Verifier: stubCaptchaVerifier{}}}}}
			},
			want: "must be PrimaryPassword, PrimaryPasskey, ExternalStep or StepRedirect",
		},
		{
			name: "single step after primary",
			flow: func(st *inmem.Store) op.LoginFlow {
				return afterPassword(st, op.RuleAlways(op.StepOneOf{Steps: []op.Step{totp(st)}, IfNoneEnrolled: op.UnenrolledSkip}))
			},
		},
		{
			name: "password or external at primary",
			flow: func(st *inmem.Store) op.LoginFlow {
				return op.LoginFlow{Primary: op.StepOneOf{Steps: []op.Step{password(st), other}}}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			st := inmem.New()
			err := compileNew(t, st, tc.flow(st))
			if tc.want == "" {
				if err != nil {
					t.Fatalf("op.New: %v", err)
				}
				return
			}
			compileRequireConfigError(t, err, tc.want)
		})
	}
}

// TestCompile_PrimaryPasswordLegacySchemesNilElement pins that a nil
// legacy scheme is refused with its position.
func TestCompile_PrimaryPasswordLegacySchemesNilElement(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	err := compileNew(t, st, op.LoginFlow{Primary: op.PrimaryPassword{
		Store:         st.UserPasswords(),
		LegacySchemes: []op.PasswordHashScheme{op.BcryptHashScheme(), nil},
	}})
	compileRequireConfigError(t, err, "PrimaryPassword.LegacySchemes[1] is nil")
}

// TestProjectStepToFlow_StepTOTP_FallsBackToProviderKey pins the
// Provider-level fallback contract: when [op.StepTOTP.EncryptionKey]
// is empty the builder consults the [op.WithMFAEncryptionKeys] surface
// and op.New constructs successfully.
func TestProjectStepToFlow_StepTOTP_FallsBackToProviderKey(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	flow := op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{{
		When: func(op.LoginContext) bool { return true },
		Then: op.StepTOTP{Store: st.TOTPs()},
	}}}
	opts := append(validBaseOptsWithStoreNoAuthn(t, st),
		op.WithMFAEncryptionKeys(bytes32("global-mfa-key-32-bytes-padding-")),
		op.WithLoginFlow(flow),
	)
	if _, err := op.New(opts...); err != nil {
		t.Fatalf("op.New: unexpected error with global fallback: %v", err)
	}
}

// TestProjectStepToFlow_StepTOTP_RejectsMissingKeyAndFallback covers
// the negative path: with neither a per-step key nor a global fallback
// configured, op.New MUST surface a configuration error mentioning
// both the per-step field and the Provider-level option.
func TestProjectStepToFlow_StepTOTP_RejectsMissingKeyAndFallback(t *testing.T) {
	t.Parallel()
	st := inmem.New()
	flow := op.LoginFlow{Primary: externalPrimary(), Rules: []op.Rule{{
		When: func(op.LoginContext) bool { return true },
		Then: op.StepTOTP{Store: st.TOTPs()},
	}}}
	opts := append(validBaseOptsWithStoreNoAuthn(t, st), op.WithLoginFlow(flow))
	_, err := op.New(opts...)
	if err == nil {
		t.Fatalf("op.New: expected error when neither per-step nor global key is set")
	}
	want := "StepTOTP.EncryptionKey is required (or configure WithMFAEncryptionKeys at the Provider level)"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("op.New: error %q does not contain %q", err.Error(), want)
	}
	var typed *op.Error
	if !errors.As(err, &typed) {
		t.Fatalf("op.New: expected *op.Error, got %T", err)
	}
	if typed.Code != "configuration_error" {
		t.Fatalf("op.Error.Code = %q, want %q", typed.Code, "configuration_error")
	}
}

// validBaseOptsWithStore is a thin wrapper over [validBaseOpts] that
// substitutes the inmem [*inmem.Store] the caller has already built
// (so the flow under test can pull substores off it). The base
// keyset / cookie / issuer come from validBaseOpts; only the store
// changes.
func validBaseOptsWithStore(tb testing.TB, st *inmem.Store) []op.Option {
	tb.Helper()
	return append(validBaseOptsWithStoreNoAuthn(tb, st), op.WithDefaults(fixtureAuthenticator()))
}

// validBaseOptsWithStoreNoAuthn is [validBaseOptsWithStore] without the
// fixture authenticator, for tests that supply their own login
// configuration through [op.WithLoginFlow].
func validBaseOptsWithStoreNoAuthn(tb testing.TB, st *inmem.Store) []op.Option {
	tb.Helper()
	return []op.Option{op.WithDefaults(
		op.WithIssuer(validIssuer),
		op.WithStore(st),
		op.WithUserStore(st.Users()),
		op.WithKeyset(validKeyset(tb)),
		op.WithCookieKeys(newRandomCookieKey(tb)),
	)}
}

// externalPrimary returns an [op.ExternalStep] suitable for use as a
// LoginFlow.Primary in tests that exercise rule-attached Steps. The
// wrapped authenticator is a minimal stub: the tests do not run the
// chain, only the compile path.
func externalPrimary() op.ExternalStep {
	return op.ExternalStep{
		Authenticator: stubExternalAuthenticator{},
		KindLabel:     op.StepKind("test.primary"),
	}
}

// stubExternalAuthenticator is the [op.Authenticator] wrapped by
// [externalPrimary]. The methods return inert values; the LoginFlow
// compile path never invokes Begin / Continue, so the inert returns
// are never observed.
type stubExternalAuthenticator struct{}

func (stubExternalAuthenticator) Type() op.FactorType { return "test.primary" }
func (stubExternalAuthenticator) AAL() op.AAL         { return op.AAL1 }
func (stubExternalAuthenticator) AMR() string         { return "pwd" }
func (stubExternalAuthenticator) Prompts() []string   { return []string{"test.primary"} }
func (stubExternalAuthenticator) Begin(_ context.Context, _ op.BeginInput) (interaction.Step, error) {
	return interaction.Step{}, errors.New("stub")
}

func (stubExternalAuthenticator) Continue(_ context.Context, _ op.ContinueInput) (interaction.Step, error) {
	return interaction.Step{}, errors.New("stub")
}

// bytes32 returns a 32-byte slice padded from the supplied seed. The
// helper avoids hard-coded byte literals that would lint-trip as
// suspicious credential material.
func bytes32(seed string) []byte {
	out := make([]byte, 32)
	copy(out, seed)
	return out
}
