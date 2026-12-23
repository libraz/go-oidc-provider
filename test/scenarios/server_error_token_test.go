package scenarios_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

const faultGrantType = "urn:example:grant-type:fault"

// faultGrant is a custom grant that answers what the test tells it to.
type faultGrant struct {
	resp op.CustomGrantResponse
	err  error
}

func (g *faultGrant) Name() string                { return faultGrantType }
func (g *faultGrant) ParamPolicy() op.ParamPolicy { return op.ParamPolicy{} }
func (g *faultGrant) Handle(context.Context, op.CustomGrantRequest) (op.CustomGrantResponse, error) {
	return g.resp, g.err
}

// exchangeForm is the /token request that exchanges a token of the client.
func (f *serverErrorFixture) exchangeForm(t *testing.T) url.Values {
	t.Helper()
	return url.Values{
		"grant_type": {txGrantType}, "subject_token": {f.token(t, f.codeForm(f.codeFlow(t, "openid"))).AccessToken},
		"subject_token_type": {txTokenTypeAT}, "resource": {txTargetAud},
	}
}

// TestServerErrorEvent_Redemption fails the redemption of every one-time
// credential and the two steps every redemption ends in.
func TestServerErrorEvent_Redemption(t *testing.T) {
	t.Parallel()

	code := func(t *testing.T, f *serverErrorFixture) url.Values {
		t.Helper()
		return f.codeForm(f.codeFlow(t, "openid"))
	}
	initiate := func(t *testing.T, f *serverErrorFixture, path, member string, form url.Values) string {
		t.Helper()
		resp := f.post(t, path, form, nil)
		defer resp.Body.Close()
		id, _ := scenariokit.DecodeJSON(t, resp)[member].(string)
		if id == "" {
			t.Fatalf("%s = %d without %s", path, resp.StatusCode, member)
		}
		return id
	}
	for _, tc := range []struct {
		name, call, stage string
		form              func(*testing.T, *serverErrorFixture) url.Values
	}{
		{name: "authorization code", call: "code.consume", stage: "code_redeem", form: code},
		{name: "access token write", call: "opaque.save", stage: "access_token_issue", form: code},
		{name: "grant closure", call: "closure.check", stage: "grant_closure_check", form: code},
		{
			name: "device code", call: "device.consume", stage: "device_code_redeem",
			form: func(t *testing.T, f *serverErrorFixture) url.Values {
				t.Helper()
				id := initiate(t, f, "/device_authorization", "device_code", url.Values{"scope": {"openid"}})
				if err := f.tk.Store.DeviceCodes().Approve(t.Context(), id, scenariokit.DefaultSubject, time.Now().UTC()); err != nil {
					t.Fatalf("Approve: %v", err)
				}
				return url.Values{"grant_type": {devURNDeviceCode}, "device_code": {id}}
			},
		},
		{
			name: "auth_req_id", call: "ciba.consume", stage: "ciba_request_redeem",
			form: func(t *testing.T, f *serverErrorFixture) url.Values {
				t.Helper()
				scenariokit.SeedSubject(t, f.tk, cibaDefaultSubject)
				id := initiate(t, f, "/bc-authorize", "auth_req_id", url.Values{"scope": {"openid"}, "login_hint": {cibaKnownLoginHint}})
				if err := f.tk.Store.CIBARequests().Approve(t.Context(), id, cibaDefaultSubject, "", time.Now().UTC()); err != nil {
					t.Fatalf("Approve: %v", err)
				}
				return url.Values{"grant_type": {cibaURNGrant}, "auth_req_id": {id}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t,
				op.WithDeviceCodeGrant(op.DeviceCodeGrant{}),
				op.WithCIBAGrant(op.CIBAGrant{HintResolver: cibaHintResolver{}}),
				op.WithAccessTokenFormat(op.AccessTokenFormatOpaque),
			)
			form := tc.form(t, f)
			f.faults.arm(tc.call, errors.New(storeFaultText))
			requireWire(t, f.post(t, "/token", form, nil), http.StatusInternalServerError, `{"error":"server_error"}`)
			requireServerErrorEvent(t, f.events, "token", tc.stage, f.client.ID, false)
		})
	}
}

// TestServerErrorEvent_ExtensionGrants fails the checks around token exchange
// and a custom grant. The grant's own event says what happened and never
// calls an outage a revoked grant or a deleted user.
func TestServerErrorEvent_ExtensionGrants(t *testing.T) {
	t.Parallel()

	exchange := func(t *testing.T, f *serverErrorFixture) url.Values {
		t.Helper()
		return f.exchangeForm(t)
	}
	custom := func(*testing.T, *serverErrorFixture) url.Values {
		return url.Values{"grant_type": {faultGrantType}}
	}
	for _, tc := range []struct {
		name, call, stage, reason, body string
		retryable                       bool
		grant                           faultGrant
		form                            func(*testing.T, *serverErrorFixture) url.Values
	}{
		{
			name: "token exchange, user store", call: "user.find", stage: "user_lookup",
			reason: "subject_lookup_failed", retryable: true, form: exchange,
		},
		{
			name: "token exchange, revocation store", call: "closure.check", stage: "grant_closure_check",
			reason: "grant_check_failed", retryable: true, form: exchange,
		},
		{
			name: "token exchange, grant store", call: "grant.find", stage: "custom_grant",
			reason: "", retryable: true, form: exchange,
		},
		{
			name: "custom grant, token without a subject", stage: "token_issue", reason: "issuance_failed", form: custom,
			grant: faultGrant{resp: op.CustomGrantResponse{BoundAccessToken: &op.BoundAccessToken{}}},
		},
		{
			name: "custom grant, unusable response", stage: "custom_grant", reason: "", form: custom,
		},
		{
			name: "custom grant, the handler's own server_error", stage: "custom_grant", reason: "", form: custom,
			grant: faultGrant{err: &op.Error{Code: "server_error", Description: "try again", Cause: errors.New(storeFaultText)}},
			body:  `{"error":"server_error","error_description":"try again"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t,
				op.WithTokenExchangeGrant(op.TokenExchangeGrant{Policy: txDecisionPolicy{decision: &op.TokenExchangeDecision{}}}),
				op.WithCustomGrant(&tc.grant),
				op.WithAccessTokenFormat(op.AccessTokenFormatOpaque),
			)
			form := tc.form(t, f)
			f.faults.arm(tc.call, errors.New(storeFaultText))
			want := tc.body
			if want == "" {
				want = `{"error":"server_error"}`
			}
			requireWire(t, f.post(t, "/token", form, nil), http.StatusInternalServerError, want)
			requireServerErrorEvent(t, f.events, "token", tc.stage, f.client.ID, tc.retryable)
			requireOwnEvent(t, f.events, audit.CustomGrantFailed, tc.reason)
		})
	}
}

// TestServerErrorEvent_ReplayWithoutCommit replays a refresh token while the
// transaction cannot commit: the client is refused as for any replay, and the
// store's failure is still reported.
func TestServerErrorEvent_ReplayWithoutCommit(t *testing.T) {
	t.Parallel()

	f := newServerErrorFixture(t, op.WithRefreshGracePeriod(0))
	first := f.token(t, f.codeForm(f.codeFlow(t, "openid offline_access")))
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}}
	f.token(t, form)
	f.faults.arm("tx.commit", errors.New(storeFaultText))
	resp := f.post(t, "/token", form, nil)
	defer resp.Body.Close()
	if body := scenariokit.DecodeJSON(t, resp); resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("replay = %d %v, want 400 invalid_grant", resp.StatusCode, body)
	}
	requireServerErrorEvent(t, f.events, "token", "refresh_transaction", f.client.ID, false)
}

// TestServerErrorEvent_StoreDeadline pins what counts as the caller giving
// up: a store that ran out of its own time failed.
func TestServerErrorEvent_StoreDeadline(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"deadline", context.DeadlineExceeded},
		{"canceled by the store while the client waits", context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newServerErrorFixture(t)
			form := f.codeForm(f.codeFlow(t, "openid"))
			f.faults.arm("user.find", tc.err)
			requireWire(t, f.post(t, "/token", form, nil), http.StatusInternalServerError, `{"error":"server_error"}`)
			requireServerErrorEvent(t, f.events, "token", "user_lookup", f.client.ID, false)
		})
	}
}

// TestServerErrorEvent_UniformAnswers fails the store behind the two
// endpoints whose answer may not show it. The event is raised only when the
// failure decided the outcome.
func TestServerErrorEvent_UniformAnswers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, path, call, stage string
		own                     audit.Event
		refresh, jwt            bool
	}{
		{name: "introspect opaque", path: "/introspect", call: "opaque.find", stage: "access_token_check", own: audit.IntrospectionError},
		{name: "introspect jwt", path: "/introspect", call: "closure.read", stage: "access_token_check", own: audit.IntrospectionError, jwt: true},
		{name: "introspect refresh", path: "/introspect", call: "refresh.find", stage: "refresh_token_lookup", own: audit.IntrospectionError, refresh: true},
		{name: "introspect refresh, other store down", path: "/introspect", call: "opaque.find", own: audit.IntrospectionError, refresh: true},
		{name: "revoke opaque lookup", path: "/revoke", call: "opaque.find", stage: "access_token_check", own: audit.TokenRevokeFailed},
		{name: "revoke opaque", path: "/revoke", call: "opaque.revoke", stage: "token_revoke", own: audit.TokenRevokeFailed},
		{name: "revoke jwt", path: "/revoke", call: "closure.write", stage: "token_revoke", own: audit.TokenRevokeFailed, jwt: true},
		{name: "revoke refresh", path: "/revoke", call: "refresh.find", stage: "refresh_token_lookup", own: audit.TokenRevokeFailed, refresh: true},
		{name: "revoke refresh, cascade fails", path: "/revoke", call: "opaque.cascade", own: audit.TokenRevokeFailed, refresh: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			format := op.AccessTokenFormatOpaque
			if tc.jwt {
				format = op.AccessTokenFormatJWT
			}
			f := newServerErrorFixture(t,
				op.WithFeature(feature.Introspect), op.WithFeature(feature.Revoke), op.WithAccessTokenFormat(format))
			issued := f.token(t, f.codeForm(f.codeFlow(t, "openid offline_access")))
			token := issued.AccessToken
			if tc.refresh {
				token = issued.RefreshToken
			}
			f.faults.arm(tc.call, errors.New(storeFaultText))
			resp := f.post(t, tc.path, url.Values{"token": {token}}, nil)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("answer = %d, want 200", resp.StatusCode)
			}
			if tc.path == "/introspect" {
				if active := scenariokit.DecodeJSON(t, resp)["active"]; active != (tc.stage == "") {
					t.Errorf("active = %v, want %v", active, tc.stage == "")
				}
			}
			if n := len(f.events.EventsByName(string(tc.own))); n != 1 {
				t.Errorf("%d %s events, want 1", n, tc.own)
			}
			if tc.stage == "" {
				if n := len(f.events.EventsByName(string(audit.EndpointServerError))); n != 0 {
					t.Errorf("%d %s events for an outcome no failure changed, want 0", n, audit.EndpointServerError)
				}
				return
			}
			requireServerErrorFields(t, f.events, map[string]string{"/introspect": "introspection", "/revoke": "revocation"}[tc.path],
				tc.stage, f.client.ID, true)
		})
	}
}
