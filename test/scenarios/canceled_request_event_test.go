package scenarios_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// cancelPolicy answers with the end of the request it was asked for.
type cancelPolicy struct{}

func (cancelPolicy) Allow(context.Context, op.TokenExchangeRequest) (*op.TokenExchangeDecision, error) {
	return nil, context.Canceled
}

// TestCanceledRequest_OwnEvents ends a store call with the cancellation of the
// request. A client that left is no fault of the store, so no warning is
// raised for the read it cut short. A store that cancels itself while the
// client waits did fail, and a session or token that outlived the request that
// should end it is reported whoever left.
func TestCanceledRequest_OwnEvents(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, path, call string
		own              audit.Event
		kept             bool
	}{
		{name: "introspection lookup", path: "/introspect", call: "opaque.find", own: audit.IntrospectionError},
		{name: "introspection client", path: "/introspect", call: "client.get", own: audit.IntrospectionError},
		{name: "token client", path: "/token", call: "client.get", own: audit.ClientAuthnFailure},
		{name: "exchanged token", path: "/token", call: "opaque.find", own: audit.TokenExchangeSubjectTokenRegistryError},
		{name: "exchange policy", path: "/token", own: audit.TokenExchangePolicyError},
		{name: "logout client", path: "/end_session", call: "client.get", own: audit.LogoutClientLookupFailed},
		{name: "logout session", path: "/end_session", call: "session.find", own: audit.SessionDestroyFailed, kept: true},
		{name: "revocation lookup", path: "/revoke", call: "opaque.find", own: audit.TokenRevokeFailed, kept: true},
		{name: "revocation", path: "/revoke", call: "opaque.revoke", own: audit.TokenRevokeFailed, kept: true},
	} {
		for who, left := range map[string]bool{"client left": true, "client waits": false} {
			t.Run(tc.name+"/"+who, func(t *testing.T) {
				t.Parallel()

				f := newServerErrorFixture(t,
					op.WithFeature(feature.Introspect), op.WithFeature(feature.Revoke),
					op.WithTokenExchangeGrant(op.TokenExchangeGrant{Policy: cancelPolicy{}}),
					op.WithAccessTokenFormat(op.AccessTokenFormatOpaque))
				form := f.exchangeForm(t)
				switch tc.path {
				case "/introspect", "/revoke":
					form = url.Values{"token": {form.Get("subject_token")}}
				case "/end_session":
					form = url.Values{"client_id": {f.client.ID}}
				}
				browser := f.browser(t)
				if tc.call == "session.find" {
					scenariokit.CompleteInteraction(t, browser, f.tk.Server.URL+f.interactionPath(t, browser),
						f.tk.Issuer, scenariokit.DefaultSubject).Body.Close()
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if left {
					cancel()
				}
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, f.tk.Server.URL+"/oidc"+tc.path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if tc.path != "/end_session" {
					req.SetBasicAuth(f.client.ID, serverErrorSecret)
				}
				for _, c := range browser.Jar.Cookies(req.URL) {
					req.AddCookie(c)
				}
				f.faults.arm(tc.call, context.Canceled)
				before := len(f.events.Events())
				f.tk.Server.Config.Handler.ServeHTTP(httptest.NewRecorder(), req)

				own := 0
				for _, ev := range f.events.Events()[before:] {
					switch {
					case ev.Name == string(tc.own):
						own++
					case left && ev.Level >= slog.LevelWarn:
						t.Errorf("%s raised at %s for a client that left", ev.Name, ev.Level)
					}
				}
				want := 1
				if left && !tc.kept {
					want = 0
				}
				if own != want {
					t.Errorf("%d %s events, want %d", own, tc.own, want)
				}
			})
		}
	}
}

// TestCanceledRequest_DeadlineIsReported ends the request in each way a request
// ends, under each error a store returns for it. Only a client that left, and a
// store that stopped because of it, raise nothing.
func TestCanceledRequest_DeadlineIsReported(t *testing.T) {
	t.Parallel()

	canceled := func(ctx context.Context) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		return ctx, cancel
	}
	expired := func(ctx context.Context) (context.Context, context.CancelFunc) {
		return context.WithTimeout(ctx, 0)
	}
	for _, tc := range []struct {
		name  string
		end   func(context.Context) (context.Context, context.CancelFunc)
		store error
		want  int
	}{
		{"client left, store cancelled", canceled, context.Canceled, 0},
		{"client left, store timed out", canceled, context.DeadlineExceeded, 1},
		{"deadline passed, store cancelled", expired, context.Canceled, 1},
		{"deadline passed, store timed out", expired, context.DeadlineExceeded, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t, op.WithFeature(feature.Introspect),
				op.WithTokenExchangeGrant(op.TokenExchangeGrant{Policy: cancelPolicy{}}),
				op.WithAccessTokenFormat(op.AccessTokenFormatOpaque))
			form := url.Values{"token": {f.exchangeForm(t).Get("subject_token")}}
			ctx, stop := tc.end(t.Context())
			defer stop()
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, f.tk.Server.URL+"/oidc/introspect", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(f.client.ID, serverErrorSecret)
			f.faults.arm("opaque.find", tc.store)
			before := len(f.events.Events())
			f.tk.Server.Config.Handler.ServeHTTP(httptest.NewRecorder(), req)

			got := 0
			for _, ev := range f.events.Events()[before:] {
				if ev.Name == string(audit.IntrospectionError) {
					got++
				}
			}
			if got != tc.want {
				t.Errorf("%d %s events, want %d", got, audit.IntrospectionError, tc.want)
			}
		})
	}
}
