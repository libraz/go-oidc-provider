package scenarios_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// requestObjectLifetimes are nbf and exp relative to the OP's clock. A
// request object may live 60 minutes from its own nbf.
var requestObjectLifetimes = []struct {
	name     string
	nbf, exp time.Duration
	accepted bool
}{
	{"60 minutes around now", -30 * time.Minute, 30 * time.Minute, true},
	{"60 minutes from a client clock ahead", 10 * time.Second, 60*time.Minute + 10*time.Second, true},
	{"61 minutes around now", -31 * time.Minute, 30 * time.Minute, false},
	{"nearly two hours around now", -59 * time.Minute, 59 * time.Minute, false},
}

// TestScenario_FAPI_V1_016_RequestObjectLifetimeRunsFromNbf drives /par under
// both FAPI 2.0 profiles.
//
// Spec: FAPI 2.0 Message Signing §5.3.1.
func TestScenario_FAPI_V1_016_RequestObjectLifetimeRunsFromNbf(t *testing.T) {
	t.Parallel()
	for _, p := range []profile.Profile{profile.FAPI2Baseline, profile.FAPI2MessageSigning} {
		for _, tc := range requestObjectLifetimes {
			t.Run(p.String()+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				f := newPrivateKeyJWTFixture(t, op.WithProfile(p), op.WithFeature(feature.DPoP), op.WithDPoPNonceSource(stubCIBADPoPNonceSource{}))
				claims := f.happyRequestObjectClaims()
				claims["nbf"] = f.clock.t.Add(tc.nbf).Unix()
				claims["exp"] = f.clock.t.Add(tc.exp).Unix()
				if p == profile.FAPI2MessageSigning {
					claims["response_mode"] = "jwt"
				}
				resp := f.parPost(t, url.Values{
					"client_id": {f.clientID},
					"request":   {f.signES256(t, requestObjectTyp, claims)},
				})
				defer func() { _ = resp.Body.Close() }()
				if !tc.accepted {
					fapiExpectError(t, resp, "invalid_request_object")
					return
				}
				if resp.StatusCode != http.StatusCreated {
					t.Errorf("status = %d, want 201 (body %v)", resp.StatusCode, scenariokit.DecodeJSON(t, resp))
				}
			})
		}
	}
}

// TestScenario_CIBA_055_SignedRequestLifetimeRunsFromNbf drives /bc-authorize
// under FAPI-CIBA.
//
// Spec: FAPI-CIBA §5.2.2.
func TestScenario_CIBA_055_SignedRequestLifetimeRunsFromNbf(t *testing.T) {
	t.Parallel()
	for _, tc := range requestObjectLifetimes {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newCIBAFAPIFixture(t)
			claims := f.happyClaims()
			claims["nbf"] = f.signTimeRef.Add(tc.nbf).Unix()
			claims["exp"] = f.signTimeRef.Add(tc.exp).Unix()
			status, body := f.bcAuthorizeFAPIForm(t, url.Values{"request": {f.signES256(t, requestObjectTyp, claims)}})
			if !tc.accepted {
				if status != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400 (body %v)", status, body)
				}
				expectCIBAError(t, body, "invalid_request")
				return
			}
			if status != http.StatusOK {
				t.Errorf("status = %d, want 200 (body %v)", status, body)
			}
		})
	}
}
