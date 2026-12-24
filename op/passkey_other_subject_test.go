package op_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/libraz/go-oidc-provider/internal/authn/passkey/passkeytest"
	"github.com/libraz/go-oidc-provider/op"
	opaudit "github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/store"
)

// paddedPasskeys lists the passkeys of ucSubject+" " with those of ucSubject
// while on, as a database that ignores trailing spaces does.
type paddedPasskeys struct {
	store.PasskeyStore
	on *atomic.Bool
}

func (s paddedPasskeys) ListBySubject(ctx context.Context, subject string) ([]*store.PasskeyRecord, error) {
	recs, err := s.PasskeyStore.ListBySubject(ctx, subject)
	if err != nil || subject != ucSubject || !s.on.Load() {
		return recs, err
	}
	others, err := s.PasskeyStore.ListBySubject(ctx, ucSubject+" ")
	return append(recs, others...), err
}

// TestPasskeyRule_PasskeyOfAnotherSubjectSignsNobodyIn asks for a passkey
// after the password, over a store that lists the passkey of another subject
// for the user. Neither that passkey nor an empty list completes the sign-in.
func TestPasskeyRule_PasskeyOfAnotherSubjectSignsNobodyIn(t *testing.T) {
	t.Parallel()

	for name, rule := range map[string]func(op.Step) op.Step{
		"required": func(s op.Step) op.Step { return s },
		"skipped when unenrolled": func(s op.Step) op.Step {
			return op.StepOneOf{Steps: []op.Step{s}, IfNoneEnrolled: op.UnenrolledSkip}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			on := new(atomic.Bool)
			f := newUCFixture(t, ucJSONDriver, func(f *ucFixture) op.LoginFlow {
				step := f.passkeyStep()
				step.Store = paddedPasskeys{f.st.Passkeys(), on}
				return op.LoginFlow{Primary: f.passwordStep(), Rules: []op.Rule{op.RuleAlways(rule(step))}}
			})
			f.seedArgonUser()
			other := f.enrollPasskey(ucSubject + " ")

			on.Store(true)
			refuse := func(handle string) {
				f.newBrowser()
				p := f.open(ucClient)
				f.requirePasskeyFault(p, f.post(p, ucCredentials()), other, handle) //nolint:bodyclose // closed by the callee.
			}
			refuse("")
			own := f.enrollPasskey(ucSubject)
			for _, handle := range []string{"", ucSubject, ucSubject + " "} {
				refuse(handle)
			}

			// A fault of the store is one error event, not a failed sign-in.
			if faults, failed := f.audit.named(opaudit.EndpointServerError), f.audit.named(opaudit.LoginFailed); len(faults) != 4 || len(failed) != 0 {
				t.Errorf("%d server error and %d failed login events, want 4 and 0", len(faults), len(failed))
			}

			on.Store(false)
			f.newBrowser()
			p := f.answer(f.open(ucClient), ucCredentials())
			loc := f.terminal(p, f.assertPasskey(p, own, ucSubject)) //nolint:bodyclose // terminal closes the body.
			if sub := f.idToken(ucClient, f.code(loc))["sub"]; sub != ucSubject {
				t.Errorf("sub = %v, want %s", sub, ucSubject)
			}
		})
	}
}

// requirePasskeyFault fails unless resp, which leads to the passkey step, is a
// 500. A step that begins all the same is answered with key, to show who that
// signs in.
func (f *ucFixture) requirePasskeyFault(p ucPage, resp *http.Response, key *passkeytest.Authenticator, handle string) {
	f.t.Helper()
	if resp.StatusCode == http.StatusOK {
		p = f.page(resp, p.target, p.csrf)
		resp = f.assertPasskey(p, key, handle)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		body, _ := io.ReadAll(resp.Body)
		f.t.Errorf("handle %q: status = %d, Location %q, body %s; want 500", handle, resp.StatusCode, resp.Header.Get("Location"), body)
	}
}

// TestPasskeyReauthentication_PasskeyOfAnotherSubjectIsRefused picks the
// signed-in account in the chooser for a request that wants a fresh sign-in.
// The passkey step is then bound to that account.
func TestPasskeyReauthentication_PasskeyOfAnotherSubjectIsRefused(t *testing.T) {
	t.Parallel()

	on := new(atomic.Bool)
	f := newUCFixture(t, ucSPA, func(f *ucFixture) op.LoginFlow {
		step := f.passkeyStep()
		step.Store = paddedPasskeys{f.st.Passkeys(), on}
		return op.LoginFlow{Primary: step}
	})
	f.st.PutUser(t.Context(), &store.User{Subject: ucSubject})
	own, other := f.enrollPasskey(ucSubject), f.enrollPasskey(ucSubject+" ")
	p := f.open(ucClient)
	f.terminal(p, f.assertPasskey(p, own, ucSubject)) //nolint:bodyclose // terminal closes the body.

	pick := func() (ucPage, *http.Response) {
		p := f.openAt(f.authorize(ucClient, url.Values{"prompt": {"select_account"}, "max_age": {"0"}}))
		accounts, _ := p.data()["accounts"].([]any)
		if len(accounts) != 1 {
			t.Fatalf("chooser offers %v, want one account", p.data())
		}
		account, _ := accounts[0].(map[string]any)
		return p, f.post(p, map[string]string{"session_id": stringOf(account["session_id"])})
	}
	on.Store(true)
	for _, handle := range []string{"", ucSubject, ucSubject + " "} {
		p, resp := pick()
		f.requirePasskeyFault(p, resp, other, handle)
	}
	on.Store(false)
	p, resp := pick()
	p = f.page(resp, p.target, p.csrf)
	f.code(f.terminal(p, f.assertPasskey(p, own, ucSubject))) //nolint:bodyclose // terminal closes the body.
}
