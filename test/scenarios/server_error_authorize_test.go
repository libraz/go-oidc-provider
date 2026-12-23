package scenarios_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/interaction"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// browser returns a client that keeps cookies and follows no redirect.
func (f *serverErrorFixture) browser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	return f.tk.HTTPClient(jar)
}

// visit sends the browser to path under the test server.
func (f *serverErrorFixture) visit(t *testing.T, browser *http.Client, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.tk.Server.URL+path, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := browser.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

// authorize sends the browser to /authorize.
func (f *serverErrorFixture) authorize(t *testing.T, browser *http.Client, extra url.Values) *http.Response {
	t.Helper()
	params := scenariokit.AuthorizeParams{
		ClientID: f.client.ID, RedirectURI: f.client.RedirectURIs[0], Scope: "openid", Extra: extra,
	}
	return f.visit(t, browser, "/oidc/auth?"+params.Values().Encode())
}

// interactionPath starts an authorization and returns the path of its
// interaction.
func (f *serverErrorFixture) interactionPath(t *testing.T, browser *http.Client) string {
	t.Helper()
	resp := f.authorize(t, browser, nil)
	defer resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("/authorize = %d without a Location: %v", resp.StatusCode, err)
	}
	return loc.Path
}

// requireServerErrorRedirect asserts that resp takes the failure to the
// client with desc and nothing more.
func requireServerErrorRedirect(t *testing.T, resp *http.Response, issuer, desc string) {
	t.Helper()
	defer resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("answer = %d without a Location: %v", resp.StatusCode, err)
	}
	want := url.Values{
		"error": {"server_error"}, "error_description": {desc}, "iss": {issuer}, "state": {scenariokit.DefaultState},
	}
	if resp.StatusCode != http.StatusFound || loc.Query().Encode() != want.Encode() {
		t.Errorf("answer = %d %s, want 302 with %s", resp.StatusCode, loc, want.Encode())
	}
}

// TestServerErrorEvent_Authorize fails what /authorize reads and writes
// before it hands the browser on.
func TestServerErrorEvent_Authorize(t *testing.T) {
	t.Parallel()

	t.Run("client lookup", func(t *testing.T) {
		t.Parallel()

		f := newServerErrorFixture(t)
		f.faults.arm("client.get", errors.New(storeFaultText))
		resp := f.authorize(t, f.browser(t), nil)
		defer resp.Body.Close()
		requireWire(t, resp, http.StatusInternalServerError,
			`{"error":"server_error","error_description":"client backend unavailable"}`)
		requireServerErrorEvent(t, f.events, "authorize", "client_lookup", "", true)
	})
	t.Run("interaction save", func(t *testing.T) {
		t.Parallel()

		f := newServerErrorFixture(t)
		f.faults.arm("interaction.save", errors.New(storeFaultText))
		resp := f.authorize(t, f.browser(t), nil)
		defer resp.Body.Close()
		requireServerErrorRedirect(t, resp, f.tk.Issuer, "could not persist interaction")
		requireServerErrorEvent(t, f.events, "authorize", "interaction_save", f.client.ID, true)
	})
	t.Run("session lookup", func(t *testing.T) {
		t.Parallel()

		f := newServerErrorFixture(t)
		browser := f.browser(t)
		scenariokit.CompleteInteraction(t, browser, f.tk.Server.URL+f.interactionPath(t, browser),
			f.tk.Issuer, scenariokit.DefaultSubject).Body.Close()
		f.faults.arm("session.find", errors.New(storeFaultText))
		resp := f.authorize(t, browser, nil)
		defer resp.Body.Close()
		requireServerErrorRedirect(t, resp, f.tk.Issuer, "session backend unavailable")
		requireServerErrorEvent(t, f.events, "authorize", "session_lookup", f.client.ID, true)
	})
	t.Run("request object replay mark", func(t *testing.T) {
		t.Parallel()

		f := newServerErrorFixture(t, op.WithFeature(feature.JAR))
		request := url.Values{"request": {requestObjectClient(t, f)()}}
		f.faults.arm("jti.mark", errors.New(storeFaultText))
		resp := f.authorize(t, f.browser(t), request)
		defer resp.Body.Close()
		requireWire(t, resp, http.StatusInternalServerError,
			`{"error":"server_error","error_description":"request object could not be checked"}`)
		requireServerErrorEvent(t, f.events, "authorize", "request_object_check", f.client.ID, true)
	})
	t.Run("signed response", func(t *testing.T) {
		t.Parallel()

		signer := newExternalSigner(t, op.AlgES256)
		f := newServerErrorFixture(t, op.WithFeature(feature.JARM),
			op.WithKeyset(op.Keyset{{KeyID: "external", Signer: signer}}))
		signer.deny(errors.New(storeFaultText))
		resp := f.authorize(t, f.browser(t), url.Values{"prompt": {"none"}, "response_mode": {"query.jwt"}})
		defer resp.Body.Close()
		requireWire(t, resp, http.StatusInternalServerError,
			"authorization response unavailable\n")
		requireServerErrorEvent(t, f.events, "authorize", "authorization_response", f.client.ID, true)
	})
	t.Run("store call canceled", func(t *testing.T) {
		t.Parallel()

		f := newServerErrorFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		f.faults.arm("client.get", ctx.Err())
		f.authorize(t, f.browser(t), nil).Body.Close()
		// The store gave up, the browser did not: still a fault of the OP.
		requireServerErrorEvent(t, f.events, "authorize", "client_lookup", "", true)
	})
}

// TestServerErrorEvent_Interaction fails what the login page reads and what
// the completed login writes.
func TestServerErrorEvent_Interaction(t *testing.T) {
	t.Parallel()

	t.Run("interaction lookup", func(t *testing.T) {
		t.Parallel()

		f := newServerErrorFixture(t)
		browser := f.browser(t)
		path := f.interactionPath(t, browser)
		f.faults.arm("interaction.find", errors.New(storeFaultText))
		resp := f.visit(t, browser, path)
		defer resp.Body.Close()
		requireWire(t, resp, http.StatusInternalServerError,
			`{"error":"server_error","error_description":"interaction store unavailable"}`)
		requireServerErrorEvent(t, f.events, "interaction", "interaction_lookup", "", true)
	})

	cases := []struct {
		call, stage, desc string
		skip              int
		retryable         bool
	}{
		// The first save shows the login form; the second follows the submission.
		{call: "interaction.swap", skip: 1, stage: "interaction_save", desc: "could not persist interaction"},
		// The completed login is saved by now, so a reload finishes it.
		{call: "session.save", stage: "session_save", desc: "could not establish session", retryable: true},
		{call: "tx.commit", stage: "authorization_commit", desc: "authorization completion unavailable", retryable: true},
	}
	for _, tc := range cases {
		t.Run(tc.call, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t)
			browser := f.browser(t)
			interactionURL := f.tk.Server.URL + f.interactionPath(t, browser)
			f.faults.armAfter(tc.skip, tc.call, errors.New(storeFaultText))
			resp := scenariokit.CompleteInteraction(t, browser, interactionURL, f.tk.Issuer, scenariokit.DefaultSubject)
			defer resp.Body.Close()
			requireWire(t, resp, http.StatusInternalServerError,
				`{"error":"server_error","error_description":"`+tc.desc+`"}`)
			requireServerErrorEvent(t, f.events, "interaction", tc.stage, f.client.ID, tc.retryable)
		})
	}
}

// faultRedirector is an external login that answers every callback through
// answer.
type faultRedirector struct {
	answer func() (interaction.Result, error)
}

func (faultRedirector) Type() op.FactorType { return "test.external" }
func (faultRedirector) AAL() op.AAL         { return op.AAL1 }
func (faultRedirector) AMR() string         { return "" }

func (faultRedirector) AuthorizeURL(_ context.Context, in op.RedirectInput) (op.RedirectTarget, error) {
	return op.RedirectTarget{URL: "https://up.example/auth?" + url.Values{
		"state": {in.State}, "redirect_uri": {in.CallbackURL},
		"code_challenge": {in.CodeChallenge}, "code_challenge_method": {"S256"},
	}.Encode()}, nil
}

func (r faultRedirector) Callback(context.Context, op.CallbackInput) (interaction.Result, error) {
	return r.answer()
}

// TestServerErrorEvent_InteractionCallback fails the return from an
// external login before and after its answer is used up.
func TestServerErrorEvent_InteractionCallback(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, stage, desc string
		// before is the store call that fails when the callback arrives.
		before string
		// during is the store call that fails once the redirector ran.
		during    string
		loginErr  error
		client    bool
		retryable bool
	}{
		{
			name: "interaction lookup", before: "interaction.find", stage: "interaction_lookup",
			desc: "interaction store unavailable", retryable: true,
		},
		{
			name: "claim", before: "interaction.swap", stage: "interaction_save",
			desc: "could not persist interaction", client: true, retryable: true,
		},
		{
			name: "external login", loginErr: errors.New(storeFaultText), stage: "authentication_step",
			desc: "orchestrator failed", client: true,
		},
		{
			name: "result", during: "interaction.swap", stage: "interaction_save",
			desc: "could not persist interaction", client: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var f *serverErrorFixture
			login := faultRedirector{answer: func() (interaction.Result, error) {
				if tc.during != "" {
					f.faults.arm(tc.during, errors.New(storeFaultText))
				}
				return interaction.Result{Subject: scenariokit.DefaultSubject}, tc.loginErr
			}}
			f = newServerErrorFixture(t, op.WithLoginFlow(op.LoginFlow{Primary: op.StepRedirect{
				Redirector: login, KindLabel: "test.external", AllowedHosts: []string{"up.example"},
			}}))
			browser := f.browser(t)
			out := f.visit(t, browser, f.interactionPath(t, browser))
			defer out.Body.Close()
			external, err := out.Location()
			if err != nil {
				t.Fatalf("interaction = %d without a Location: %v", out.StatusCode, err)
			}
			if tc.before != "" {
				f.faults.arm(tc.before, errors.New(storeFaultText))
			}
			answer := url.Values{"state": {external.Query().Get("state")}, "code": {"c"}}
			failed := f.visit(t, browser, "/oidc/callback/test.external?"+answer.Encode())
			defer failed.Body.Close()
			requireWire(t, failed,
				http.StatusInternalServerError, `{"error":"server_error","error_description":"`+tc.desc+`"}`)
			client := ""
			if tc.client {
				client = f.client.ID
			}
			requireServerErrorEvent(t, f.events, "interaction_callback", tc.stage, client, tc.retryable)
		})
	}
}
