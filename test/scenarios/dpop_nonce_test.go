package scenarios_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// oneNonce accepts and issues one nonce.
type oneNonce string

func (n oneNonce) IssueNonce() string         { return string(n) }
func (n oneNonce) Validate(nonce string) bool { return nonce == string(n) }

// proofRequest is a request that is good but for the nonce of its proof.
func proofRequest(t *testing.T, endpoint, nonce string) (*dpopFixture, *http.Response) {
	t.Helper()
	f := newDPoPFixture(t, op.WithDPoPNonceSource(oneNonce("good-nonce")), op.WithFeature(feature.PAR))
	key := newDPoPKey(t)
	send := func(path, token string, form url.Values, opts dpopProofOpts) *http.Response {
		opts.htu = f.tk.Issuer + path
		method := http.MethodPost
		if form == nil {
			method = http.MethodGet
		}
		opts.method = method
		req, err := http.NewRequestWithContext(context.Background(), method, f.tk.Server.URL+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "DPoP "+token)
		} else {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth(f.clientID, f.secret)
		}
		req.Header.Set("DPoP", makeDPoPProof(t, key, opts))
		resp, err := f.tk.HTTPClient(nil).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if endpoint == "/oidc/par" {
		pkce := scenariokit.NewPKCEPair("")
		return f, send(endpoint, "", url.Values{
			"client_id": {f.clientID}, "response_type": {"code"}, "redirect_uri": {f.redirect}, "scope": {"openid"},
			"state": {"s"}, "nonce": {"n"}, "code_challenge": {pkce.Challenge}, "code_challenge_method": {pkce.Method},
		}, dpopProofOpts{jti: "par", nonce: nonce})
	}
	code, verifier := f.runFlow(t)
	redeem := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.redirect}, "code_verifier": {verifier}}
	if endpoint == "/oidc/token" {
		return f, send(endpoint, "", redeem, dpopProofOpts{jti: "token", nonce: nonce})
	}
	issued := send("/oidc/token", "", redeem, dpopProofOpts{jti: "token", nonce: "good-nonce"})
	defer issued.Body.Close()
	token, _ := scenariokit.DecodeJSON(t, issued)["access_token"].(string)
	bound := boundUserinfo{token: token}
	return f, send(endpoint, token, nil, dpopProofOpts{jti: "userinfo", nonce: nonce, ath: bound.ath()})
}

// requireNonceChallenge sends a proof with nonce and requires the challenge
// that hands the client a nonce the server accepts.
func requireNonceChallenge(t *testing.T, endpoint, nonce string, status int) {
	t.Helper()
	_, resp := proofRequest(t, endpoint, nonce)
	defer resp.Body.Close()
	if resp.StatusCode != status || resp.Header.Get("DPoP-Nonce") != "good-nonce" {
		t.Errorf("status = %d, DPoP-Nonce = %q; want %d with a nonce", resp.StatusCode, resp.Header.Get("DPoP-Nonce"), status)
	}
	if status == http.StatusUnauthorized {
		if challenge := resp.Header.Get("WWW-Authenticate"); !strings.HasPrefix(challenge, "DPoP ") || !strings.Contains(challenge, `error="use_dpop_nonce"`) {
			t.Errorf("WWW-Authenticate = %q, want a DPoP use_dpop_nonce challenge", challenge)
		}
	} else if body := scenariokit.DecodeJSON(t, resp); body["error"] != "use_dpop_nonce" {
		t.Errorf("error = %v, want use_dpop_nonce", body["error"])
	}
	if _, good := proofRequest(t, endpoint, "good-nonce"); good.StatusCode >= http.StatusBadRequest {
		t.Errorf("control with an accepted nonce: status = %d", good.StatusCode)
		good.Body.Close()
	} else {
		good.Body.Close()
	}
}

// TestScenario_DPOP_023_UnknownNonceAtUserinfo sends a nonce the server did
// not issue.
//
// Spec: RFC 9449 §9.
func TestScenario_DPOP_023_UnknownNonceAtUserinfo(t *testing.T) {
	t.Parallel()
	requireNonceChallenge(t, "/oidc/userinfo", "stale", http.StatusUnauthorized)
}

// TestScenario_DPOP_024_UnknownNonceAtToken sends a nonce the server did not
// issue.
//
// Spec: RFC 9449 §8.
func TestScenario_DPOP_024_UnknownNonceAtToken(t *testing.T) {
	t.Parallel()
	requireNonceChallenge(t, "/oidc/token", "stale", http.StatusBadRequest)
}

// TestScenario_DPOP_025_MissingNonceAtPAR leaves the nonce out.
//
// Spec: RFC 9449 §8, RFC 9126 §2.
func TestScenario_DPOP_025_MissingNonceAtPAR(t *testing.T) {
	t.Parallel()
	requireNonceChallenge(t, "/oidc/par", "", http.StatusBadRequest)
}

// TestScenario_DPOP_026_MissingNonceAtUserinfo leaves the nonce out.
//
// Spec: RFC 9449 §9.
func TestScenario_DPOP_026_MissingNonceAtUserinfo(t *testing.T) {
	t.Parallel()
	requireNonceChallenge(t, "/oidc/userinfo", "", http.StatusUnauthorized)
}

// TestScenario_DPOP_027_MissingNonceAtToken leaves the nonce out.
//
// Spec: RFC 9449 §8.
func TestScenario_DPOP_027_MissingNonceAtToken(t *testing.T) {
	t.Parallel()
	requireNonceChallenge(t, "/oidc/token", "", http.StatusBadRequest)
}
