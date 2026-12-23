package scenarios_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/op/testkit"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// stepRig drives one browser through an interaction, one step at a time.
type stepRig struct {
	tk      *testkit.Provider
	browser *http.Client
	params  scenariokit.AuthorizeParams
	url     string // the open interaction
	csrf    string
}

// stepAnswer is what the OP shows or answers for one step.
type stepAnswer struct {
	status   int
	location string
	cookies  []*http.Cookie
	Type     string `json:"type"`
	StateRef string `json:"state_ref"`
}

func newStepRig(t *testing.T, opts ...testkit.Option) *stepRig {
	t.Helper()
	tk := testkit.NewProvider(t, opts...)
	rp, _ := clRegisterRP(t, tk, "rp-steps")
	clSeedAlice(t, tk)
	return &stepRig{tk: tk, browser: newBCLBrowser(t, tk), params: scenariokit.AuthorizeParams{
		ClientID: rp.ID, RedirectURI: rp.RedirectURIs[0], Scope: "openid", PKCE: scenariokit.NewPKCEPair(""),
	}}
}

// open sends the authorization request and returns the step it leads to.
func (r *stepRig) open(t *testing.T) stepAnswer {
	t.Helper()
	resp := mustPairwiseGET(t, r.browser, r.tk.Server.URL+"/oidc/auth?"+r.params.Values().Encode())
	defer resp.Body.Close()
	location := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.Contains(location, "/oidc/interaction/") {
		t.Fatalf("/auth = %d to %q, want a redirect to an interaction", resp.StatusCode, location)
	}
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	r.url = r.tk.Server.URL + u.Path
	return r.send(t, http.MethodGet, http.NoBody)
}

// answer submits values for step.
func (r *stepRig) answer(t *testing.T, step stepAnswer, values map[string]string) stepAnswer {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"state_ref": step.StateRef, "values": values})
	if err != nil {
		t.Fatal(err)
	}
	return r.send(t, http.MethodPost, bytes.NewReader(raw))
}

func (r *stepRig) send(t *testing.T, method string, body io.Reader) stepAnswer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, r.url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", r.tk.Issuer)
	req.Header.Set("X-CSRF-Token", r.csrf)
	resp, err := r.browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := stepAnswer{status: resp.StatusCode, location: resp.Header.Get("Location"), cookies: resp.Cookies()}
	if out.location == "" {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s %s = %d %s", method, r.url, resp.StatusCode, raw)
		}
	}
	if c := scenariokit.FindCookie(out.cookies, "__Host-oidc_csrf"); c != nil {
		r.csrf = c.Value
	}
	return out
}

func signIn(subject string) map[string]string {
	return map[string]string{testkit.SubjectFieldName: subject}
}

// requireLoginRequired checks that the client receives login_required, no code.
func requireLoginRequired(t *testing.T, got stepAnswer, redirectURI string) {
	t.Helper()
	u, err := url.Parse(got.location)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got.location, redirectURI) || u.Query().Get("error") != "login_required" || u.Query().Has("code") {
		t.Errorf("consent answer = %d to %q, want login_required at the client", got.status, got.location)
	}
}

// TestScenario_ITX_021_SessionEndedBeforeConsentAnswer ends the session a
// consent page was shown for before the user answers it.
//
// Spec: OIDC Core §3.1.2.6.
func TestScenario_ITX_021_SessionEndedBeforeConsentAnswer(t *testing.T) {
	t.Parallel()
	capture := scenariokit.NewAuditCapture()
	r := newStepRig(t, testkit.WithOptions(op.WithAuditLogger(capture.Logger())))
	scenariokit.RunCodeFlowWithClient(t, r.tk, r.browser, scenariokit.DefaultSubject, r.params)
	created := capture.EventsByName("session.created")
	if len(created) != 1 {
		t.Fatalf("%d sessions created, want 1", len(created))
	}
	r.params.Extra = url.Values{"prompt": {"consent"}}
	consent := r.open(t)
	if consent.Type != "consent.scope" {
		t.Fatalf("the interaction shows %q, want consent.scope", consent.Type)
	}
	if err := r.tk.Store.Sessions().Delete(t.Context(), attrString(created[0], "session_id")); err != nil {
		t.Fatal(err)
	}
	requireLoginRequired(t, r.answer(t, consent, map[string]string{"approved_scopes": "openid"}), r.params.RedirectURI)
}

// TestScenario_ITX_022_OtherUserSignsInBeforeConsentAnswer has another tab
// sign in as somebody else while a consent page is open.
//
// Spec: OIDC Core §3.1.2.6 / RFC 9700.
func TestScenario_ITX_022_OtherUserSignsInBeforeConsentAnswer(t *testing.T) {
	t.Parallel()
	r := newStepRig(t)
	scenariokit.SeedSubject(t, r.tk, "bob")
	scenariokit.RunCodeFlowWithClient(t, r.tk, r.browser, scenariokit.DefaultSubject, r.params)
	other := r.params
	r.params.Extra = url.Values{"prompt": {"consent"}}
	consent := r.open(t)

	server, err := url.Parse(r.tk.Server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var tab []*http.Cookie // of the open page; the session is shared
	for _, c := range r.browser.Jar.Cookies(server) {
		if c.Name != "__Host-oidc_session" {
			tab = append(tab, &http.Cookie{Name: c.Name, Value: c.Value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		}
	}
	other.Extra = url.Values{"prompt": {"login"}}
	if flow := scenariokit.RunCodeFlowWithClient(t, r.tk, r.browser, "bob", other); flow.Code == "" {
		t.Fatalf("the other user got no code: %+v", flow)
	}
	r.browser.Jar.SetCookies(server, tab)
	requireLoginRequired(t, r.answer(t, consent, map[string]string{"approved_scopes": "openid"}), r.params.RedirectURI)
}

// TestScenario_ITX_052_SessionCookieIsPersistent reads the cookie a sign-in
// sets.
//
// Spec: OIDC Core §3.1.2.3.
func TestScenario_ITX_052_SessionCookieIsPersistent(t *testing.T) {
	t.Parallel()
	r := newStepRig(t)
	step := r.open(t)
	var session *http.Cookie
	for _, values := range []map[string]string{signIn(scenariokit.DefaultSubject), {"approved_scopes": "openid"}} {
		step = r.answer(t, step, values)
		if c := scenariokit.FindCookie(step.cookies, "__Host-oidc_session"); c != nil {
			session = c
		}
	}
	if session == nil || session.MaxAge <= int((24*time.Hour).Seconds()) {
		t.Errorf("session cookie = %v, want one that outlives the browser", session)
	}
}

// termsPage is a step the client never asks for; it repeats until accepted.
type termsPage struct{}

const termsPrompt = "example.terms"

func (termsPage) Name() string                   { return termsPrompt }
func (termsPage) Trigger() op.InteractionTrigger { return op.TriggerAfterAuthn }

func (termsPage) Begin(context.Context, op.BeginInput) (interaction.Step, error) {
	return interaction.Step{Prompt: &interaction.Prompt{Type: termsPrompt, Inputs: []interaction.FieldSpec{{Name: "accept"}}}}, nil
}

func (p termsPage) Continue(ctx context.Context, in op.ContinueInput) (interaction.Step, error) {
	if in.Submission.Values["accept"] != "yes" {
		return p.Begin(ctx, op.BeginInput{})
	}
	return interaction.Step{Result: &interaction.Result{}}, nil
}

// openTerms signs in, consents and returns the step that follows.
func (r *stepRig) openTerms(t *testing.T) stepAnswer {
	t.Helper()
	consent := r.answer(t, r.open(t), signIn(scenariokit.DefaultSubject))
	if consent.Type != "consent.scope" {
		t.Fatalf("after sign-in: %+v, want consent.scope", consent)
	}
	return r.answer(t, consent, map[string]string{"approved_scopes": "openid"})
}

// TestScenario_ITX_071_StepTheClientDidNotAskFor adds a step of the embedder's
// to a plain request.
//
// Spec: extension API.
func TestScenario_ITX_071_StepTheClientDidNotAskFor(t *testing.T) {
	t.Parallel()
	r := newStepRig(t, testkit.WithOptions(op.WithInteractions(termsPage{})))
	if step := r.openTerms(t); step.Type != termsPrompt {
		t.Errorf("after consent: %+v, want %s", step, termsPrompt)
	}
}

// TestScenario_ITX_061_RefusedAnswerAsksAgain refuses the embedder's step once.
//
// Spec: extension API.
func TestScenario_ITX_061_RefusedAnswerAsksAgain(t *testing.T) {
	t.Parallel()
	r := newStepRig(t, testkit.WithOptions(op.WithInteractions(termsPage{})))
	first := r.openTerms(t)
	again := r.answer(t, first, map[string]string{"accept": "no"})
	if again.status != http.StatusOK || again.Type != termsPrompt || again.StateRef == "" || again.StateRef == first.StateRef {
		t.Errorf("after a refused answer: %+v, want %s under a new state_ref", again, termsPrompt)
	}
}

// TestScenario_ITX_072_StepRepeatsUntilSatisfied accepts the step at the third
// time; a reload of the page does not get around it.
//
// Spec: extension API.
func TestScenario_ITX_072_StepRepeatsUntilSatisfied(t *testing.T) {
	t.Parallel()
	r := newStepRig(t, testkit.WithOptions(op.WithInteractions(termsPage{})))
	step := r.openTerms(t)
	for range 2 {
		r.answer(t, step, map[string]string{"accept": "no"})
		if step = r.send(t, http.MethodGet, http.NoBody); step.Type != termsPrompt {
			t.Fatalf("a reload shows %+v, want %s", step, termsPrompt)
		}
	}
	step = r.answer(t, step, map[string]string{"accept": "yes"})
	if !strings.HasPrefix(step.location, r.params.RedirectURI+"?") || !strings.Contains(step.location, "code=") {
		t.Errorf("after acceptance: %+v, want a code", step)
	}
}

// movingClock is the anchor plus an offset a test moves.
type movingClock struct{ offset atomic.Int64 }

func (c *movingClock) Now() time.Time { return dpopAnchor.Add(time.Duration(c.offset.Load())) }

// TestScenario_SES_001_ExpiredSessionIsNotReused returns after the session has
// expired.
//
// Spec: OIDC Core §3.1.2.3.
func TestScenario_SES_001_ExpiredSessionIsNotReused(t *testing.T) {
	t.Parallel()
	clock := &movingClock{}
	capture := scenariokit.NewAuditCapture()
	r := newStepRig(t, testkit.WithClock(clock), testkit.WithOptions(op.WithAuditLogger(capture.Logger())))
	scenariokit.RunCodeFlowWithClient(t, r.tk, r.browser, scenariokit.DefaultSubject, r.params)

	clock.offset.Store(int64(time.Hour))
	resp := mustPairwiseGET(t, r.browser, r.tk.Server.URL+"/oidc/auth?"+r.params.Values().Encode())
	defer resp.Body.Close()
	if location := resp.Header.Get("Location"); !strings.HasPrefix(location, r.params.RedirectURI) {
		t.Fatalf("with a live session: %d to %q, want the client", resp.StatusCode, location)
	}

	clock.offset.Store(int64(400 * 24 * time.Hour))
	step := r.open(t)
	step = r.answer(t, step, signIn(scenariokit.DefaultSubject))
	if step.location == "" {
		step = r.answer(t, step, map[string]string{"approved_scopes": "openid"})
	}
	if !strings.Contains(step.location, "code=") {
		t.Fatalf("after the new sign-in: %+v, want a code", step)
	}
	created := capture.EventsByName("session.created")
	if len(created) != 2 || attrString(created[0], "session_id") == attrString(created[1], "session_id") {
		t.Errorf("%d sessions created, want 2 with their own ids", len(created))
	}
}
