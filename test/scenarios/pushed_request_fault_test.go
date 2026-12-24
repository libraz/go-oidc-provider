package scenarios_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

func (t faultTx) PushedAuthRequests() store.PushedAuthRequestStore {
	return faultPARs{t.Tx.PushedAuthRequests(), t.faults}
}

func (s faultPARs) Consume(ctx context.Context, uri string) (*store.PushedAuthRequest, error) {
	if err := s.faults.check("par.consume"); err != nil {
		return nil, err
	}
	return s.PushedAuthRequestStore.Consume(ctx, uri)
}

func (s faultCodes) Find(ctx context.Context, id string) (*store.AuthorizationCode, error) {
	if err := s.faults.check("code.find"); err != nil {
		return nil, err
	}
	return s.AuthorizationCodeStore.Find(ctx, id)
}

func (t faultTx) Rollback() error {
	return errors.Join(t.faults.check("tx.rollback"), t.Tx.Rollback())
}

// push sends a request to /par and returns the /authorize path that uses it.
func (f *serverErrorFixture) push(t *testing.T) string {
	t.Helper()
	resp := f.post(t, "/par", url.Values{
		"response_type": {"code"}, "redirect_uri": {"https://rp.example/cb"}, "scope": {"openid"},
		"state": {scenariokit.DefaultState}, "nonce": {"n"},
		"code_challenge_method": {"S256"}, "code_challenge": {jarPKCEChallenge},
	}, nil)
	defer resp.Body.Close()
	var out struct {
		RequestURI string `json:"request_uri"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.RequestURI == "" {
		t.Fatalf("/par = %d without a request_uri: %v", resp.StatusCode, err)
	}
	return "/oidc/auth?" + url.Values{"client_id": {f.client.ID}, "request_uri": {out.RequestURI}}.Encode()
}

// signIn completes a login for path and returns the last answer.
func (f *serverErrorFixture) signIn(t *testing.T, browser *http.Client, path string, before func()) *http.Response {
	t.Helper()
	resp := f.visit(t, browser, path)
	defer resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("/authorize = %d without a Location: %v", resp.StatusCode, err)
	}
	before()
	return scenariokit.CompleteInteraction(t, browser, f.tk.Server.URL+loc.Path, f.tk.Issuer, scenariokit.DefaultSubject)
}

// requireRedirect asserts the error and the code the client is sent.
func requireRedirect(t *testing.T, resp *http.Response, wantError string, wantCode bool) {
	t.Helper()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("answer = %d without a Location: %v", resp.StatusCode, err)
	}
	if q := loc.Query(); q.Get("error") != wantError || q.Has("code") != wantCode {
		t.Errorf("redirect = %s, want error %q, code present %v", loc, wantError, wantCode)
	}
}

// TestPushedRequest_ConsumeFailure fails the redemption of a request_uri for a
// signed-in browser and for one that has just logged in. Only a request_uri
// that is used up or unknown is the client's mistake.
func TestPushedRequest_ConsumeFailure(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		err    error
		client bool
		status int // of the answer to a login
	}{
		{"fault", errors.New(storeFaultText), false, http.StatusInternalServerError},
		{"deadline", context.DeadlineExceeded, false, http.StatusInternalServerError},
		{"conflict", store.ErrConflict, false, http.StatusServiceUnavailable},
		{"consumed", store.ErrAlreadyConsumed, true, 0},
		{"unknown", store.ErrNotFound, true, 0},
	} {
		t.Run("signed in/"+tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, op.WithFeature(feature.PAR))
			browser := f.browser(t)
			f.signIn(t, browser, f.push(t), func() {}).Body.Close()
			path := f.push(t)
			f.faults.arm("par.consume", tc.err)
			resp := f.visit(t, browser, path)
			defer resp.Body.Close()
			if tc.client {
				requireRedirect(t, resp, "access_denied", false)
				requireNoServerErrorEvents(t, f)
				return
			}
			requireRedirect(t, resp, "server_error", false)
			requireServerErrorEvent(t, f.events, "authorize", "authorization_commit", f.client.ID, true)
			f.faults.arm("", nil)
			again := f.visit(t, browser, path)
			defer again.Body.Close()
			requireRedirect(t, again, "", true)
		})
		t.Run("login/"+tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, op.WithFeature(feature.PAR))
			resp := f.signIn(t, f.browser(t), f.push(t), func() { f.faults.arm("par.consume", tc.err) })
			defer resp.Body.Close()
			if tc.client {
				requireRedirect(t, resp, "access_denied", false)
				requireNoServerErrorEvents(t, f)
				return
			}
			requireWire(t, resp, tc.status,
				`{"error":"server_error","error_description":"authorization completion unavailable"}`)
			requireServerErrorEvent(t, f.events, "interaction", "authorization_commit", f.client.ID, true)
		})
	}
}

func requireNoServerErrorEvents(t *testing.T, f *serverErrorFixture) {
	t.Helper()
	if n := len(f.events.EventsByName(string(audit.EndpointServerError))); n != 0 {
		t.Errorf("%d %s events, want 0", n, audit.EndpointServerError)
	}
}

// TestPushedRequest_CommitFailure fails the commit of a code for a signed-in
// browser. The commit may still have taken effect and used the request_uri
// up, unless the store refused it for a conflict.
func TestPushedRequest_CommitFailure(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		err       error
		pushed    bool
		retryable bool
	}{
		{"pushed, fault", errors.New(storeFaultText), true, false},
		{"pushed, deadline", context.DeadlineExceeded, true, false},
		{"pushed, conflict", store.ErrConflict, true, true},
		{"not pushed, fault", errors.New(storeFaultText), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, op.WithFeature(feature.PAR))
			browser := f.browser(t)
			f.signIn(t, browser, f.push(t), func() {}).Body.Close()
			path := ""
			if tc.pushed {
				path = f.push(t)
			}
			f.faults.arm("tx.commit", tc.err)
			var resp *http.Response
			if tc.pushed {
				resp = f.visit(t, browser, path)
			} else {
				resp = f.authorize(t, browser, nil)
			}
			requireServerErrorRedirect(t, resp, f.tk.Issuer, "could not commit authorization code")
			requireServerErrorEvent(t, f.events, "authorize", "authorization_commit", f.client.ID, tc.retryable)
		})
	}
}

// TestPushedRequest_SpentBesideFault spends the request_uri before a login
// completes, and then fails the store while the OP finds out whether another
// request stored the code. The spent request_uri must not hide the outage.
func TestPushedRequest_SpentBesideFault(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, call string
		skip       int
		fault      bool
	}{
		{"no fault", "", 0, false},
		{"rollback", "tx.rollback", 0, true},
		{"second code lookup", "code.find", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, op.WithFeature(feature.PAR))
			path := f.push(t)
			pushed, err := url.Parse(path)
			if err != nil {
				t.Fatal(err)
			}
			resp := f.signIn(t, f.browser(t), path, func() {
				if _, err := f.tk.Store.PushedAuthRequests().Consume(t.Context(), pushed.Query().Get("request_uri")); err != nil {
					t.Fatalf("spend request_uri: %v", err)
				}
				f.faults.armAfter(tc.skip, tc.call, errors.New(storeFaultText))
			})
			defer resp.Body.Close()
			if !tc.fault {
				requireRedirect(t, resp, "access_denied", false)
				requireNoServerErrorEvents(t, f)
				return
			}
			requireWire(t, resp, http.StatusInternalServerError,
				`{"error":"server_error","error_description":"authorization completion unavailable"}`)
			requireServerErrorEvent(t, f.events, "interaction", "authorization_commit", f.client.ID, true)
			for _, c := range resp.Cookies() {
				if c.MaxAge < 0 {
					t.Errorf("cookie %s is cleared, want the interaction kept", c.Name)
				}
			}
		})
	}
}
