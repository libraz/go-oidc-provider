package authn_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/authn"
	"github.com/libraz/go-oidc-provider/internal/authn/lockout"
	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

const (
	redirectKind         = "myorg.upstream"
	redirectUpstreamHost = "up.example.com"
	redirectCallbackURL  = "https://op.example.com/callback/" + redirectKind
)

// fakeRedirector records every call and answers from optional scripts;
// by default it builds a valid authorization URL and returns a Result for
// user-1 authenticated at the callback tick's reference time.
type fakeRedirector struct {
	typeID op.FactorType
	aal    op.AAL
	amr    string
	build  func(in op.RedirectInput) (op.RedirectTarget, error)
	result func(in op.CallbackInput) (interaction.Result, error)

	mu          sync.Mutex
	authorizeIn []op.RedirectInput
	callbackIn  []op.CallbackInput
}

func newFakeRedirector() *fakeRedirector {
	return &fakeRedirector{typeID: "myorg.upstream", aal: op.AAL2}
}

func (r *fakeRedirector) Type() op.FactorType { return r.typeID }
func (r *fakeRedirector) AAL() op.AAL         { return r.aal }
func (r *fakeRedirector) AMR() string         { return r.amr }

func (r *fakeRedirector) AuthorizeURL(_ context.Context, in op.RedirectInput) (op.RedirectTarget, error) {
	r.mu.Lock()
	r.authorizeIn = append(r.authorizeIn, in)
	r.mu.Unlock()
	if r.build != nil {
		return r.build(in)
	}
	return op.RedirectTarget{URL: upstreamURL(redirectUpstreamHost, in.State, in.CodeChallenge)}, nil
}

func (r *fakeRedirector) Callback(_ context.Context, in op.CallbackInput) (interaction.Result, error) {
	r.mu.Lock()
	r.callbackIn = append(r.callbackIn, in)
	r.mu.Unlock()
	if r.result != nil {
		return r.result(in)
	}
	return interaction.Result{Subject: "user-1", AuthTime: fakeNow()}, nil
}

func (r *fakeRedirector) authorizeCalls() []op.RedirectInput {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.authorizeIn)
}

func (r *fakeRedirector) callbackCalls() []op.CallbackInput {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.callbackIn)
}

// enrolledRedirector is a fakeRedirector that also reports enrollment.
type enrolledRedirector struct {
	*fakeRedirector
	enrolled bool
}

func (r *enrolledRedirector) Enrolled(context.Context, string) (bool, error) { return r.enrolled, nil }

func upstreamURL(host, state, challenge string) string {
	return "https://" + host + "/authorize?" + redirectQuery(state, challenge)
}

func redirectQuery(state, challenge string) string {
	return "state=" + state + "&code_challenge=" + challenge + "&code_challenge_method=S256"
}

func redirectStep(r op.Redirector, hosts ...string) authn.LoginFlowStep {
	if len(hosts) == 0 {
		hosts = []string{redirectUpstreamHost}
	}
	return authn.LoginFlowStep{
		Kind:     redirectKind,
		Redirect: &authn.RedirectSpec{Redirector: r, CallbackURL: redirectCallbackURL, AllowedHosts: hosts},
	}
}

type redirectFixture struct {
	o        *authn.Orchestrator
	emitter  *recordingAuditEmitter
	observer *recordingObserver
}

func newRedirectFixture(t *testing.T, spec authn.LoginFlowSpec) *redirectFixture {
	t.Helper()
	flow, err := authn.CompileLoginFlow(spec)
	if err != nil {
		t.Fatalf("CompileLoginFlow: %v", err)
	}
	f := &redirectFixture{emitter: &recordingAuditEmitter{}, observer: &recordingObserver{}}
	f.o, err = authn.New(authn.Config{
		LoginFlow:      flow,
		AuditEmitter:   f.emitter,
		Observers:      []op.LoginAttemptObserver{f.observer},
		StateRefSigner: newSigner(t),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return f
}

// begin ticks a fresh chain whose first step is the redirect step and
// requires the tick to end in an outbound redirect.
func (f *redirectFixture) begin(t *testing.T, st authn.State) authn.State {
	t.Helper()
	next, step, err := f.o.Tick(context.Background(), st, authn.Input{Now: fakeNow()})
	if err != nil {
		t.Fatalf("begin Tick: %v", err)
	}
	requireOutbound(t, next, step)
	return next
}

func requireOutbound(t *testing.T, st authn.State, step interaction.Step) {
	t.Helper()
	if step.Prompt != nil || step.Result != nil {
		t.Fatalf("step = %+v, want empty", step)
	}
	if st.Outbound == "" || st.RedirectPending == nil {
		t.Fatalf("Outbound = %q, RedirectPending = %+v; want both set", st.Outbound, st.RedirectPending)
	}
}

// claim binds the callback carrying the state of st.Outbound.
func (f *redirectFixture) claim(t *testing.T, st authn.State) (authn.State, authn.CallbackArrival) {
	t.Helper()
	a := arrival(outboundState(t, st.Outbound))
	claimed, err := f.o.ClaimCallback(st, a, fakeNow())
	if err != nil {
		t.Fatalf("ClaimCallback: %v", err)
	}
	return claimed, a
}

func (f *redirectFixture) callback(st authn.State, a authn.CallbackArrival, now time.Time) (authn.State, interaction.Step, error) {
	return f.o.Tick(context.Background(), st, authn.Input{Callback: &a, Now: now})
}

func arrival(state string) authn.CallbackArrival {
	return authn.CallbackArrival{
		Kind:  redirectKind,
		State: state,
		Query: url.Values{"state": {state}, "code": {"upstream-code"}},
	}
}

func outboundState(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse outbound: %v", err)
	}
	return u.Query().Get("state")
}

func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestRedirectOutboundURL(t *testing.T) {
	t.Parallel()

	q := redirectQuery
	padded := func(n int) func(s, c string) string {
		return func(s, c string) string {
			base := "https://up.example.com/authorize?" + q(s, c) + "&pad="
			return base + strings.Repeat("x", n-len(base))
		}
	}
	at := func(prefix, suffix string) func(s, c string) string {
		return func(s, c string) string { return prefix + q(s, c) + suffix }
	}
	rows := []struct {
		name   string
		build  func(s, c string) string
		accept bool
	}{
		{"empty", func(string, string) string { return "" }, false},
		{"relative", at("/authorize?", ""), false},
		{"scheme-relative", at("//up.example.com/authorize?", ""), false},
		{"http", at("http://up.example.com/authorize?", ""), false},
		{"javascript", at("javascript:alert(1)//?", ""), false},
		{"data", at("data:text/html,x?", ""), false},
		{"uppercase scheme", at("HTTPS://up.example.com/authorize?", ""), true},
		{"userinfo", at("https://user@up.example.com/authorize?", ""), false},
		{"empty host", at("https:///authorize?", ""), false},
		{"host not allowed", at("https://evil.example.com/authorize?", ""), false},
		{"port not allowed", at("https://up.example.com:8443/authorize?", ""), false},
		{"allowed host with port", at("https://alt.example.com:8443/authorize?", ""), true},
		{"allowed host without its port", at("https://alt.example.com/authorize?", ""), false},
		{"op host even when allowed", at("https://op.example.com/authorize?", ""), false},
		{"percent-encoded host", at("https://%75p.example.com/authorize?", ""), false},
		{"fragment", at("https://up.example.com/authorize?", "#x"), false},
		{"empty fragment", at("https://up.example.com/authorize?", "#"), false},
		{"space", at("https://up.example.com/a b?", ""), false},
		{"nul", at("https://up.example.com/a\x00?", ""), false},
		{"del", at("https://up.example.com/a\x7f?", ""), false},
		{"non-ascii", at("https://up.example.com/é?", ""), false},
		{"backslash", at("https://up.example.com\\@evil.example.com/?", ""), false},
		{"length 8192", padded(8192), true},
		{"length 8193", padded(8193), false},
		{"state missing", func(_, c string) string {
			return "https://up.example.com/a?code_challenge=" + c + "&code_challenge_method=S256"
		}, false},
		{"state mismatch", func(_, c string) string { return upstreamURL(redirectUpstreamHost, "other", c) }, false},
		{"state twice", func(s, c string) string { return upstreamURL(redirectUpstreamHost, s, c) + "&state=" + s }, false},
		{"challenge missing", func(s, _ string) string {
			return "https://up.example.com/a?state=" + s + "&code_challenge_method=S256"
		}, false},
		{"challenge mismatch", func(s, _ string) string { return upstreamURL(redirectUpstreamHost, s, "other") }, false},
		{"challenge twice", func(s, c string) string {
			return upstreamURL(redirectUpstreamHost, s, c) + "&code_challenge=" + c
		}, false},
		{"method missing", func(s, c string) string {
			return "https://up.example.com/a?state=" + s + "&code_challenge=" + c
		}, false},
		{"method plain", func(s, c string) string {
			return "https://up.example.com/a?state=" + s + "&code_challenge=" + c + "&code_challenge_method=plain"
		}, false},
		{"method twice", func(s, c string) string {
			return upstreamURL(redirectUpstreamHost, s, c) + "&code_challenge_method=S256"
		}, false},
		{"other parameters", func(s, c string) string {
			return "https://up.example.com/authorize?client_id=rp&scope=openid&nonce=n&prompt=login&" + q(s, c)
		}, true},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newFakeRedirector()
			var built string
			r.build = func(in op.RedirectInput) (op.RedirectTarget, error) {
				built = tc.build(in.State, in.CodeChallenge)
				return op.RedirectTarget{URL: built}, nil
			}
			f := newRedirectFixture(t, authn.LoginFlowSpec{
				Primary: redirectStep(r, redirectUpstreamHost, "alt.example.com:8443", "op.example.com"),
			})
			st, step, err := f.o.Tick(context.Background(), initialState(), authn.Input{Now: fakeNow()})
			events := f.emitter.snapshot()
			if tc.accept {
				if err != nil {
					t.Fatalf("Tick: %v", err)
				}
				requireOutbound(t, st, step)
				if st.Outbound != built {
					t.Errorf("Outbound = %q, want %q", st.Outbound, built)
				}
				if got := stepBeginFailedEvents(events); len(got) != 0 {
					t.Errorf("begin-failed events = %+v, want none", got)
				}
				return
			}
			if err == nil || errors.Is(err, authn.ErrFactorAbort) {
				t.Fatalf("Tick err = %v, want a server-class error", err)
			}
			if st.Outbound != "" || st.RedirectPending != nil {
				t.Errorf("Outbound = %q, RedirectPending = %+v; want neither", st.Outbound, st.RedirectPending)
			}
			assertBeginFailed(t, events, redirectKind, "redirect_url_invalid")
			state := r.authorizeCalls()[0].State
			if s := fmt.Sprintf("%+v %v", events, err); strings.Contains(s, state) {
				t.Errorf("state leaked into the audit record or error: %s", s)
			}
		})
	}
}

func TestRedirectScratchBound(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		size   int
		accept bool
	}{
		{"nil", -1, true},
		{"16384", 16384, true},
		{"16385", 16385, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newFakeRedirector()
			var scratch []byte
			if tc.size >= 0 {
				scratch = make([]byte, tc.size)
			}
			r.build = func(in op.RedirectInput) (op.RedirectTarget, error) {
				return op.RedirectTarget{URL: upstreamURL(redirectUpstreamHost, in.State, in.CodeChallenge), Scratch: scratch}, nil
			}
			f := newRedirectFixture(t, authn.LoginFlowSpec{Primary: redirectStep(r)})
			st, step, err := f.o.Tick(context.Background(), initialState(), authn.Input{Now: fakeNow()})
			if tc.accept {
				if err != nil {
					t.Fatalf("Tick: %v", err)
				}
				requireOutbound(t, st, step)
				if len(st.FactorScratch) != len(scratch) {
					t.Errorf("FactorScratch length = %d, want %d", len(st.FactorScratch), len(scratch))
				}
				return
			}
			if err == nil || errors.Is(err, authn.ErrFactorAbort) {
				t.Fatalf("Tick err = %v, want a server-class error", err)
			}
			if st.Outbound != "" || st.RedirectPending != nil {
				t.Errorf("Outbound = %q, RedirectPending = %+v; want neither", st.Outbound, st.RedirectPending)
			}
			assertBeginFailed(t, f.emitter.snapshot(), redirectKind, "error")
		})
	}
}

func TestRedirectBeginRecordsPending(t *testing.T) {
	t.Parallel()

	r := newFakeRedirector()
	scratch := []byte("nonce-and-acr")
	r.build = func(in op.RedirectInput) (op.RedirectTarget, error) {
		return op.RedirectTarget{URL: upstreamURL(redirectUpstreamHost, in.State, in.CodeChallenge), Scratch: scratch}, nil
	}
	f := newRedirectFixture(t, authn.LoginFlowSpec{Primary: redirectStep(r)})
	initial := initialState()
	initial.FreshAuthDemanded = true
	initial.RequestedScopes = []string{"openid", "profile"}
	st := f.begin(t, initial)

	calls := r.authorizeCalls()
	if len(calls) != 1 {
		t.Fatalf("AuthorizeURL calls = %d, want 1", len(calls))
	}
	in := calls[0]
	if len(in.State) != 43 || in.CallbackURL != redirectCallbackURL || !in.ReauthRequired ||
		in.RemoteIP != initial.RemoteIP || in.ClientID != initial.ClientID || in.Subject != "" ||
		!slices.Equal(in.RequestedScopes, initial.RequestedScopes) || !in.AuthTime.Equal(fakeNow()) {
		t.Errorf("RedirectInput = %+v", in)
	}
	p := st.RedirectPending
	stateHash := sha256.Sum256([]byte(in.State))
	if p.Kind != redirectKind || !slices.Equal(p.StateHash, stateHash[:]) || p.Claimed ||
		!p.IssuedAt.Equal(fakeNow()) || !p.ExpiresAt.Equal(fakeNow().Add(10*time.Minute)) {
		t.Errorf("RedirectPending = %+v", p)
	}
	if len(p.CodeVerifier) != 43 || s256(p.CodeVerifier) != in.CodeChallenge {
		t.Errorf("CodeVerifier does not match the challenge handed to AuthorizeURL")
	}
	if strings.Contains(st.Outbound, p.CodeVerifier) {
		t.Errorf("Outbound carries the code verifier")
	}
	if st.StepCounter != initial.StepCounter+1 || st.ActiveStepKind != redirectKind || !slices.Equal(st.FactorScratch, scratch) {
		t.Errorf("StepCounter = %d, ActiveStepKind = %q, FactorScratch = %q", st.StepCounter, st.ActiveStepKind, st.FactorScratch)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if strings.Contains(string(raw), in.State) || strings.Contains(string(raw), "up.example.com") ||
		!strings.Contains(string(raw), `"redirect_pending"`) {
		t.Errorf("persisted State = %s; want redirect_pending, no outbound URL and no raw state", raw)
	}
}

func TestRedirectReBeginInvalidatesEarlierState(t *testing.T) {
	t.Parallel()

	r := newFakeRedirector()
	f := newRedirectFixture(t, authn.LoginFlowSpec{Primary: redirectStep(r)})
	first := f.begin(t, initialState())
	firstState := outboundState(t, first.Outbound)

	second := f.begin(t, first)
	secondState := outboundState(t, second.Outbound)
	if len(r.authorizeCalls()) != 2 || secondState == firstState {
		t.Fatalf("re-Begin: AuthorizeURL calls = %d, state reused = %v", len(r.authorizeCalls()), secondState == firstState)
	}
	if _, err := f.o.ClaimCallback(second, arrival(firstState), fakeNow()); authn.CallbackRejectReason(err) != authn.CallbackRejectStateMismatch {
		t.Errorf("claim with the replaced state: err = %v, want state_mismatch", err)
	}
	if _, err := f.o.ClaimCallback(second, arrival(secondState), fakeNow()); err != nil {
		t.Errorf("claim with the current state: %v", err)
	}
}

func TestRedirectFactorChoiceBeginsOnce(t *testing.T) {
	t.Parallel()

	r := newFakeRedirector()
	const choiceKind = "one_of(myorg.upstream,password)"
	f := newRedirectFixture(t, authn.LoginFlowSpec{
		Primary: oneOfStep(choiceKind, authn.UnenrolledDeny, passwordStep(), redirectStep(r)),
	})
	st, step, err := f.o.Tick(context.Background(), initialState(), authn.Input{Now: fakeNow()})
	if err != nil || step.Prompt == nil || step.Prompt.Type != interaction.PromptTypeChooseFactor {
		t.Fatalf("first Tick = %+v, %v; want the factor-choice prompt", step, err)
	}
	if n := len(r.authorizeCalls()); n != 0 {
		t.Fatalf("AuthorizeURL calls before the choice = %d, want 0", n)
	}
	st, step, err = submitValues(f.o, st, step.Prompt, map[string]string{interaction.FactorChoiceField: redirectKind})
	if err != nil {
		t.Fatalf("choice Tick: %v", err)
	}
	requireOutbound(t, st, step)
	if n := len(r.authorizeCalls()); n != 1 {
		t.Errorf("AuthorizeURL calls after the choice = %d, want 1", n)
	}
	if st.ActiveStepKind != redirectKind {
		t.Errorf("ActiveStepKind = %q, want %q", st.ActiveStepKind, redirectKind)
	}

	claimed, a := f.claim(t, st)
	done, _, err := f.callback(claimed, a, fakeNow())
	if err != nil {
		t.Fatalf("callback Tick: %v", err)
	}
	if !slices.Contains(done.CompletedStepKinds, redirectKind) || !slices.Contains(done.CompletedStepKinds, choiceKind) {
		t.Errorf("CompletedStepKinds = %v, want both the redirect and the one-of kind", done.CompletedStepKinds)
	}
}

func TestRedirectClaimCallback(t *testing.T) {
	t.Parallel()

	r := newFakeRedirector()
	f := newRedirectFixture(t, authn.LoginFlowSpec{Primary: redirectStep(r)})
	pending := f.begin(t, initialState())
	state := outboundState(t, pending.Outbound)
	claimed, _ := f.claim(t, pending)
	expiry := pending.RedirectPending.ExpiresAt

	other := func(a authn.CallbackArrival) authn.CallbackArrival { a.Kind = "myorg.other"; return a }
	rows := []struct {
		name   string
		st     authn.State
		a      authn.CallbackArrival
		now    time.Time
		reason string
	}{
		{"no pending", initialState(), arrival(state), fakeNow(), authn.CallbackRejectNoPending},
		{"already claimed", claimed, arrival(state), fakeNow(), authn.CallbackRejectNoPending},
		{"path kind differs", pending, other(arrival(state)), fakeNow(), authn.CallbackRejectKindMismatch},
		{"active step differs", func() authn.State { s := pending; s.ActiveStepKind = "myorg.other"; return s }(), arrival(state), fakeNow(), authn.CallbackRejectKindMismatch},
		{"kind before expiry", pending, other(arrival(state)), expiry, authn.CallbackRejectKindMismatch},
		{"expired at ExpiresAt", pending, arrival(state), expiry, authn.CallbackRejectExpired},
		{"expiry before state", pending, arrival("wrong"), expiry, authn.CallbackRejectExpired},
		{"state differs", pending, arrival("wrong"), fakeNow(), authn.CallbackRejectStateMismatch},
		{"state empty", pending, arrival(""), fakeNow(), authn.CallbackRejectStateMismatch},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			before := tc.st
			var pendingBefore authn.RedirectPending
			if before.RedirectPending != nil {
				pendingBefore = *before.RedirectPending
			}
			got, err := f.o.ClaimCallback(tc.st, tc.a, tc.now)
			if !errors.Is(err, authn.ErrCallbackRejected) || authn.CallbackRejectReason(err) != tc.reason {
				t.Fatalf("err = %v (reason %q), want reason %q", err, authn.CallbackRejectReason(err), tc.reason)
			}
			if !reflect.DeepEqual(got, before) {
				t.Errorf("State changed on rejection:\n got %+v\nwant %+v", got, before)
			}
			if before.RedirectPending != nil && !reflect.DeepEqual(*before.RedirectPending, pendingBefore) {
				t.Errorf("rejection mutated the pending")
			}
		})
	}

	t.Run("accepted before ExpiresAt", func(t *testing.T) {
		t.Parallel()
		got, err := f.o.ClaimCallback(pending, arrival(state), expiry.Add(-time.Nanosecond))
		if err != nil {
			t.Fatalf("ClaimCallback: %v", err)
		}
		if !got.RedirectPending.Claimed || got.StepCounter != pending.StepCounter+1 {
			t.Errorf("Claimed = %v, StepCounter = %d; want true, %d", got.RedirectPending.Claimed, got.StepCounter, pending.StepCounter+1)
		}
		if pending.RedirectPending.Claimed {
			t.Errorf("claim mutated the input State's pending")
		}
	})
}

func TestRedirectCallbackRejectedErrors(t *testing.T) {
	t.Parallel()

	err := authn.NewCallbackRejected(authn.CallbackRejectMalformed)
	if !errors.Is(err, authn.ErrCallbackRejected) || authn.CallbackRejectReason(err) != authn.CallbackRejectMalformed {
		t.Errorf("NewCallbackRejected = %v, reason %q", err, authn.CallbackRejectReason(err))
	}
	if errors.Is(err, authn.ErrFactorAbort) {
		t.Errorf("a callback rejection must not read as a factor abort")
	}
	if got := authn.CallbackRejectReason(errors.New("other")); got != "" {
		t.Errorf("CallbackRejectReason(other) = %q, want empty", got)
	}
}

func TestRedirectCallbackTickRequiresClaim(t *testing.T) {
	t.Parallel()

	r := newFakeRedirector()
	f := newRedirectFixture(t, authn.LoginFlowSpec{Primary: redirectStep(r)})
	pending := f.begin(t, initialState())
	state := outboundState(t, pending.Outbound)
	claimed, _ := f.claim(t, pending)

	wrongKind := arrival(state)
	wrongKind.Kind = "myorg.other"
	// Cleanup runs after the parallel subtests finish.
	t.Cleanup(func() {
		if n := len(r.callbackCalls()); n != 0 {
			t.Errorf("Callback calls = %d, want 0", n)
		}
	})
	for _, tc := range []struct {
		name string
		st   authn.State
		a    authn.CallbackArrival
	}{
		{"unclaimed", pending, arrival(state)},
		{"claimed, other state", claimed, arrival("wrong")},
		{"claimed, other kind", claimed, wrongKind},
		{"no pending", initialState(), arrival(state)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := f.callback(tc.st, tc.a, fakeNow()); !errors.Is(err, authn.ErrInvalidStep) {
				t.Errorf("err = %v, want ErrInvalidStep", err)
			}
		})
	}
}

func TestRedirectCallbackRecordsWithoutAdvancing(t *testing.T) {
	t.Parallel()

	r := newFakeRedirector()
	scratch := []byte("nonce")
	r.build = func(in op.RedirectInput) (op.RedirectTarget, error) {
		return op.RedirectTarget{URL: upstreamURL(redirectUpstreamHost, in.State, in.CodeChallenge), Scratch: scratch}, nil
	}
	var secondBegins atomic.Int32
	second := successAuth(op.FactorTOTP, op.AAL2, "otp", "user-1")
	inner := second.beginFn
	second.beginFn = func(ctx context.Context, in op.BeginInput) (interaction.Step, error) {
		secondBegins.Add(1)
		return inner(ctx, in)
	}
	f := newRedirectFixture(t, authn.LoginFlowSpec{
		Primary: redirectStep(r),
		Rules:   []authn.LoginFlowRule{alwaysRule(authn.LoginFlowStep{Kind: "totp", Authenticator: second})},
	})
	pending := f.begin(t, initialState())
	verifier := pending.RedirectPending.CodeVerifier
	claimed, a := f.claim(t, pending)

	st, step, err := f.callback(claimed, a, fakeNow())
	if err != nil {
		t.Fatalf("callback Tick: %v", err)
	}
	if step.Prompt != nil || step.Result != nil || st.Outbound != "" {
		t.Errorf("callback Tick step = %+v, Outbound = %q; want neither", step, st.Outbound)
	}
	if n := secondBegins.Load(); n != 0 {
		t.Errorf("next step Begin calls after the callback = %d, want 0", n)
	}
	if st.RedirectPending != nil || st.FactorScratch != nil || st.Subject != "user-1" ||
		len(st.Factors) != 1 || st.Factors[0].Type != "myorg.upstream" || !slices.Contains(st.CompletedStepKinds, redirectKind) {
		t.Errorf("State after callback = %+v", st)
	}
	calls := r.callbackCalls()
	if len(calls) != 1 {
		t.Fatalf("Callback calls = %d, want 1", len(calls))
	}
	in := calls[0]
	if in.CodeVerifier != verifier || !slices.Equal(in.Scratch, scratch) || !reflect.DeepEqual(in.Query, a.Query) ||
		in.RemoteIP != pending.RemoteIP || in.ClientID != pending.ClientID {
		t.Errorf("CallbackInput = %+v", in)
	}

	if _, _, err := f.callback(st, a, fakeNow()); !errors.Is(err, authn.ErrInvalidStep) {
		t.Errorf("replayed callback Tick err = %v, want ErrInvalidStep", err)
	}
	if _, err := f.o.ClaimCallback(st, a, fakeNow()); authn.CallbackRejectReason(err) != authn.CallbackRejectNoPending {
		t.Errorf("replayed claim err = %v, want no_pending", err)
	}
	if n := len(r.callbackCalls()); n != 1 {
		t.Errorf("Callback calls after replay = %d, want 1", n)
	}

	_, step, err = f.o.Tick(context.Background(), st, authn.Input{Now: fakeNow()})
	if err != nil || step.Prompt == nil || secondBegins.Load() != 1 {
		t.Errorf("resume Tick = %+v, %v, second Begin calls %d; want the next prompt once", step, err, secondBegins.Load())
	}
}

func TestRedirectCallbackErrorMapping(t *testing.T) {
	t.Parallel()

	boom := errors.New("upstream token endpoint unreachable")
	for _, tc := range []struct {
		name       string
		err        error
		wantAbort  bool
		wantDenied bool
		wantFailed bool
	}{
		{"denied", op.ErrFactorDenied, true, true, false},
		{"abort", op.ErrFactorAbort, true, false, false},
		{"retry ends like abort", fmt.Errorf("bad code: %w", op.ErrFactorRetry), true, false, true},
		{"server fault", boom, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newFakeRedirector()
			r.result = func(op.CallbackInput) (interaction.Result, error) { return interaction.Result{}, tc.err }
			f := newRedirectFixture(t, authn.LoginFlowSpec{Primary: redirectStep(r)})
			claimed, a := f.claim(t, f.begin(t, initialState()))

			st, _, err := f.callback(claimed, a, fakeNow())
			if err == nil {
				t.Fatal("callback Tick err = nil")
			}
			if errors.Is(err, authn.ErrFactorAbort) != tc.wantAbort || errors.Is(err, authn.ErrFactorDenied) != tc.wantDenied {
				t.Errorf("err = %v; abort %v denied %v, want %v %v",
					err, errors.Is(err, authn.ErrFactorAbort), errors.Is(err, authn.ErrFactorDenied), tc.wantAbort, tc.wantDenied)
			}
			if errors.Is(err, authn.ErrFactorRetry) {
				t.Errorf("err = %v still reads as a retry; a redirect step has no prompt to re-present", err)
			}
			if st.RedirectPending != nil || st.FactorScratch != nil || len(st.Factors) != 0 {
				t.Errorf("State after failure = %+v; want the pending and scratch spent, no factor", st)
			}
			failed := slices.ContainsFunc(f.observer.snapshot(), func(e op.LoginAttempt) bool { return e.Outcome == authn.AttemptFailure })
			if failed != tc.wantFailed {
				t.Errorf("observer failure recorded = %v, want %v", failed, tc.wantFailed)
			}
		})
	}
}

func TestRedirectResultChecks(t *testing.T) {
	t.Parallel()

	issued := fakeNow()
	now := issued.Add(5 * time.Minute)
	for _, tc := range []struct {
		name    string
		fresh   bool
		res     interaction.Result
		aal     op.AAL
		amr     string
		wantErr error
	}{
		{name: "auth_time zero", res: interaction.Result{Subject: "user-1"}, wantErr: authn.ErrFactorAbort},
		{name: "auth_time now+60s", res: interaction.Result{Subject: "user-1", AuthTime: now.Add(60 * time.Second)}},
		{name: "auth_time now+61s", res: interaction.Result{Subject: "user-1", AuthTime: now.Add(61 * time.Second)}, wantErr: authn.ErrFactorAbort},
		{name: "fresh, issued-60s", fresh: true, res: interaction.Result{Subject: "user-1", AuthTime: issued.Add(-60 * time.Second)}},
		{name: "fresh, issued-61s", fresh: true, res: interaction.Result{Subject: "user-1", AuthTime: issued.Add(-61 * time.Second)}, wantErr: authn.ErrFactorAbort},
		{name: "first sign-in, old auth_time", res: interaction.Result{Subject: "user-1", AuthTime: issued.Add(-24 * time.Hour)}},
		{name: "primary without subject", res: interaction.Result{AuthTime: now}, wantErr: authn.ErrInvalidStep},
		{name: "AAL3 without UV", aal: op.AAL3, res: interaction.Result{Subject: "user-1", AuthTime: now}, wantErr: authn.ErrAAL3RequiresUV},
		{name: "unregistered amr dropped", amr: "fed", res: interaction.Result{Subject: "user-1", AuthTime: now}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newFakeRedirector()
			if tc.aal != 0 {
				r.aal = tc.aal
			}
			r.amr = tc.amr
			r.result = func(op.CallbackInput) (interaction.Result, error) { return tc.res, nil }
			f := newRedirectFixture(t, authn.LoginFlowSpec{Primary: redirectStep(r)})
			initial := initialState()
			initial.ReauthRequired = true
			initial.FreshAuthDemanded = tc.fresh
			claimed, a := f.claim(t, f.begin(t, initial))

			st, _, err := f.callback(claimed, a, now)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if len(st.Factors) != 0 {
					t.Errorf("Factors = %+v, want none recorded", st.Factors)
				}
				return
			}
			if err != nil {
				t.Fatalf("callback Tick: %v", err)
			}
			if len(st.Factors) != 1 || st.Factors[0].AMR != "" || !st.AuthTime.Equal(tc.res.AuthTime) {
				t.Errorf("Factors = %+v, AuthTime = %v", st.Factors, st.AuthTime)
			}
		})
	}
}

func TestRedirectResultSubjectMismatchAtRule(t *testing.T) {
	t.Parallel()

	r := newFakeRedirector()
	r.result = func(op.CallbackInput) (interaction.Result, error) {
		return interaction.Result{Subject: "user-2", AuthTime: fakeNow()}, nil
	}
	f := newRedirectFixture(t, authn.LoginFlowSpec{
		Primary: passwordStep(),
		Rules:   []authn.LoginFlowRule{alwaysRule(redirectStep(r))},
	})
	st, step, err := f.o.Tick(context.Background(), initialState(), authn.Input{Now: fakeNow()})
	if err != nil {
		t.Fatalf("first Tick: %v", err)
	}
	st, step, err = submitValues(f.o, st, step.Prompt, map[string]string{"password": "x"})
	if err != nil {
		t.Fatalf("password Tick: %v", err)
	}
	requireOutbound(t, st, step)
	if got := r.authorizeCalls()[0].Subject; got != "user-1" {
		t.Errorf("RedirectInput.Subject = %q, want the bound user-1", got)
	}
	claimed, a := f.claim(t, st)
	if _, _, err := f.callback(claimed, a, fakeNow()); !errors.Is(err, authn.ErrSubjectMismatch) {
		t.Errorf("err = %v, want ErrSubjectMismatch", err)
	}
}

func TestRedirectGetTick(t *testing.T) {
	t.Parallel()

	r := newFakeRedirector()
	f := newRedirectFixture(t, authn.LoginFlowSpec{Primary: redirectStep(r)})
	claimed, _ := f.claim(t, f.begin(t, initialState()))

	st, step, err := f.o.Tick(context.Background(), claimed, authn.Input{Now: fakeNow()})
	if !errors.Is(err, authn.ErrFactorAbort) {
		t.Fatalf("GET Tick on a claimed pending: err = %v, want an abort", err)
	}
	if step.Prompt != nil || st.Outbound != "" || st.RedirectPending != nil {
		t.Errorf("step = %+v, Outbound = %q, RedirectPending = %+v; want none", step, st.Outbound, st.RedirectPending)
	}
	if len(r.authorizeCalls()) != 1 || len(r.callbackCalls()) != 0 {
		t.Errorf("AuthorizeURL calls = %d, Callback calls = %d; want 1, 0", len(r.authorizeCalls()), len(r.callbackCalls()))
	}

	// The aborted attempt leaves nothing pending, so the next GET begins afresh.
	f.begin(t, st)
	if n := len(r.authorizeCalls()); n != 2 {
		t.Errorf("AuthorizeURL calls after the next GET = %d, want 2", n)
	}
}

func newRedirectLockoutCounter(t *testing.T) *lockout.Counter {
	t.Helper()
	clock := &lockoutClock{t: fakeNow()}
	counter, err := lockout.New(inmem.New(inmem.WithClock(clock)).AuthnLockouts(), clock)
	if err != nil {
		t.Fatalf("lockout.New: %v", err)
	}
	return counter
}

// passPrimary ticks a password Primary through and returns the tick that
// begins the rule-position step after it.
func passPrimary(t *testing.T, o *authn.Orchestrator) (authn.State, interaction.Step, error) {
	t.Helper()
	st, step, err := o.Tick(context.Background(), initialState(), authn.Input{Now: fakeNow()})
	if err != nil || step.Prompt == nil {
		t.Fatalf("first Tick = %+v, %v; want the password prompt", step, err)
	}
	return submitValues(o, st, step.Prompt, map[string]string{"password": "x"})
}

func TestRedirectLockout(t *testing.T) {
	t.Parallel()

	t.Run("locked subject is refused before AuthorizeURL", func(t *testing.T) {
		t.Parallel()
		counter := newRedirectLockoutCounter(t)
		for range lockout.ThresholdShort {
			if _, err := recordFailure(context.Background(), counter, lockoutSubject); err != nil {
				t.Fatalf("RecordFailure: %v", err)
			}
		}
		r := newFakeRedirector()
		f := newRedirectFixture(t, authn.LoginFlowSpec{
			Primary: passwordStep(),
			Rules:   []authn.LoginFlowRule{alwaysRule(redirectStep(authn.WithRedirectLockoutCounter(r, counter)))},
		})
		st, _, err := passPrimary(t, f.o)
		if !errors.Is(err, authn.ErrFactorLocked) {
			t.Fatalf("err = %v, want ErrFactorLocked", err)
		}
		if st.Outbound != "" || len(r.authorizeCalls()) != 0 {
			t.Errorf("Outbound = %q, AuthorizeURL calls = %d; want none", st.Outbound, len(r.authorizeCalls()))
		}
		assertBeginFailed(t, f.emitter.snapshot(), redirectKind, "locked")
	})

	t.Run("retry counts, success resets", func(t *testing.T) {
		t.Parallel()
		counter := newRedirectLockoutCounter(t)
		remaining := func() int {
			s, err := counter.Status(context.Background(), lockoutSubject)
			if err != nil {
				t.Fatalf("Status: %v", err)
			}
			return s.Remaining
		}
		full := remaining()
		r := newFakeRedirector()
		retry := true
		r.result = func(op.CallbackInput) (interaction.Result, error) {
			if retry {
				return interaction.Result{}, op.ErrFactorRetry
			}
			return interaction.Result{Subject: "user-1", AuthTime: fakeNow()}, nil
		}
		f := newRedirectFixture(t, authn.LoginFlowSpec{
			Primary: passwordStep(),
			Rules:   []authn.LoginFlowRule{alwaysRule(redirectStep(authn.WithRedirectLockoutCounter(r, counter)))},
		})
		st, step, err := passPrimary(t, f.o)
		if err != nil {
			t.Fatalf("password Tick: %v", err)
		}
		requireOutbound(t, st, step)
		claimed, a := f.claim(t, st)
		st, _, err = f.callback(claimed, a, fakeNow())
		if !errors.Is(err, authn.ErrFactorAbort) {
			t.Fatalf("retry callback err = %v, want an abort", err)
		}
		if got := remaining(); got != full-1 {
			t.Errorf("remaining after a retry = %d, want %d", got, full-1)
		}

		retry = false
		claimed, a = f.claim(t, f.begin(t, st))
		if _, _, err := f.callback(claimed, a, fakeNow()); err != nil {
			t.Fatalf("success callback: %v", err)
		}
		if got := remaining(); got != full {
			t.Errorf("remaining after a success = %d, want %d", got, full)
		}
	})
}

// TestRedirectLockout_FaultIsNotCounted confirms a callback that fails
// without a verdict on the credential, such as an unreachable upstream,
// leaves the failure count as it was.
func TestRedirectLockout_FaultIsNotCounted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	counter := newRedirectLockoutCounter(t)
	before, err := counter.Status(ctx, lockoutSubject)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	r := newFakeRedirector()
	fault := errors.New("upstream unreachable")
	r.result = func(op.CallbackInput) (interaction.Result, error) { return interaction.Result{}, fault }
	_, err = authn.WithRedirectLockoutCounter(r, counter).Callback(ctx, op.CallbackInput{Subject: lockoutSubject})
	if !errors.Is(err, fault) {
		t.Fatalf("Callback err = %v, want the upstream fault", err)
	}
	after, err := counter.Status(ctx, lockoutSubject)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if after.Remaining != before.Remaining {
		t.Errorf("remaining after a fault = %d, want %d", after.Remaining, before.Remaining)
	}
}

func TestRedirectEnrollmentChecker(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name            string
		redirectEnrolls bool
		viaLockout      bool
	}{
		{"redirect not enrolled", false, false},
		{"redirect enrolled", true, false},
		{"redirect not enrolled behind the lockout wrapper", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &enrolledRedirector{fakeRedirector: newFakeRedirector(), enrolled: tc.redirectEnrolls}
			var redirector op.Redirector = r
			if tc.viaLockout {
				redirector = authn.WithRedirectLockoutCounter(r, newRedirectLockoutCounter(t))
				if _, ok := redirector.(op.EnrollmentChecker); !ok {
					t.Fatal("the lockout wrapper hides the EnrollmentChecker")
				}
			}
			totp := probed(op.FactorTOTP, !tc.redirectEnrolls)
			f := newRedirectFixture(t, authn.LoginFlowSpec{
				Primary: passwordStep(),
				Rules: []authn.LoginFlowRule{alwaysRule(oneOfStep("one_of(myorg.upstream,totp)", authn.UnenrolledDeny,
					redirectStep(redirector), authn.LoginFlowStep{Kind: "totp", Authenticator: totp}))},
			})
			st, step, err := passPrimary(t, f.o)
			if err != nil {
				t.Fatalf("password Tick: %v", err)
			}
			if tc.redirectEnrolls {
				requireOutbound(t, st, step)
				return
			}
			if step.Prompt == nil || st.Outbound != "" || len(r.authorizeCalls()) != 0 {
				t.Errorf("step = %+v, Outbound = %q, AuthorizeURL calls = %d; want the totp prompt only",
					step, st.Outbound, len(r.authorizeCalls()))
			}
		})
	}
}

func TestRedirectCompileRejects(t *testing.T) {
	t.Parallel()

	r := newFakeRedirector()
	withSpec := func(mut func(*authn.LoginFlowStep)) authn.LoginFlowStep {
		s := redirectStep(r)
		spec := *s.Redirect
		s.Redirect = &spec
		mut(&s)
		return s
	}
	for _, tc := range []struct {
		name string
		spec authn.LoginFlowSpec
	}{
		{"nil Redirector", authn.LoginFlowSpec{Primary: withSpec(func(s *authn.LoginFlowStep) { s.Redirect.Redirector = nil })}},
		{"Redirect and Authenticator", authn.LoginFlowSpec{Primary: withSpec(func(s *authn.LoginFlowStep) {
			s.Authenticator = successAuth(op.FactorPassword, op.AAL1, "pwd", "user-1")
		})}},
		{"captcha", authn.LoginFlowSpec{Primary: passwordStep(), Rules: []authn.LoginFlowRule{
			alwaysRule(withSpec(func(s *authn.LoginFlowStep) { s.IsCaptcha = true })),
		}}},
		{"relative callback URL", authn.LoginFlowSpec{Primary: withSpec(func(s *authn.LoginFlowStep) { s.Redirect.CallbackURL = "/callback/x" })}},
		{"registration", authn.LoginFlowSpec{Primary: passwordStep(), Registration: redirectStep(r)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := authn.CompileLoginFlow(tc.spec); err == nil {
				t.Error("CompileLoginFlow accepted the flow")
			}
		})
	}
}
