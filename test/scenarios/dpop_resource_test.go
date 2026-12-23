package scenarios_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// boundUserinfo holds an access token bound to key and calls /userinfo with it.
type boundUserinfo struct {
	*dpopFixture
	key   dpopKey
	token string
}

func newBoundUserinfo(t *testing.T) *boundUserinfo {
	t.Helper()
	f := &boundUserinfo{dpopFixture: newDPoPFixture(t), key: newDPoPKey(t)}
	code, verifier := f.runFlow(t)
	resp := f.postToken(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.redirect}, "code_verifier": {verifier},
	}, makeDPoPProof(t, f.key, dpopProofOpts{htu: f.tokenHTU(), jti: "token"}))
	defer resp.Body.Close()
	body := scenariokit.DecodeJSON(t, resp)
	f.token, _ = body["access_token"].(string)
	if f.token == "" || body["token_type"] != "DPoP" {
		t.Fatalf("/token = %d %v, want a DPoP-bound access token", resp.StatusCode, body)
	}
	return f
}

// proof is a proof for method at /userinfo; an empty ath leaves the claim out.
func (f *boundUserinfo) proof(t *testing.T, key dpopKey, method, ath string) string {
	t.Helper()
	return makeDPoPProof(t, key, dpopProofOpts{method: method, htu: f.tk.Issuer + "/oidc/userinfo", ath: ath, jti: "userinfo-" + ath + method})
}

func (f *boundUserinfo) ath() string {
	sum := sha256.Sum256([]byte(f.token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// call sends the token under scheme, or in the form body when scheme is empty.
func (f *boundUserinfo) call(t *testing.T, scheme, proof string) (int, string) {
	t.Helper()
	method, form := http.MethodGet, ""
	if scheme == "" {
		method, form = http.MethodPost, url.Values{"access_token": {f.token}}.Encode()
	}
	req, err := http.NewRequestWithContext(context.Background(), method, f.tk.Server.URL+"/oidc/userinfo", strings.NewReader(form))
	if err != nil {
		t.Fatal(err)
	}
	if scheme == "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req.Header.Set("Authorization", scheme+" "+f.token)
	}
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("WWW-Authenticate")
}

// requireRefused checks for the DPoP challenge, then that the same token is
// good with a valid proof.
func (f *boundUserinfo) requireRefused(t *testing.T, scheme, proof string) {
	t.Helper()
	status, challenge := f.call(t, scheme, proof)
	if status != http.StatusUnauthorized || !strings.HasPrefix(challenge, "DPoP ") || !strings.Contains(challenge, `error="invalid_token"`) {
		t.Errorf("status = %d, WWW-Authenticate = %q; want 401 with a DPoP invalid_token challenge", status, challenge)
	}
	if status, _ = f.call(t, "DPoP", f.proof(t, f.key, http.MethodGet, f.ath())); status != http.StatusOK {
		t.Errorf("control with a valid proof: status = %d, want 200", status)
	}
}

// TestScenario_DPOP_003_BearerSchemeRejectedForDPoPToken downgrades a bound
// token to the Bearer scheme.
//
// Spec: RFC 9449 §7.1, §7.2.
func TestScenario_DPOP_003_BearerSchemeRejectedForDPoPToken(t *testing.T) {
	t.Parallel()
	f := newBoundUserinfo(t)
	f.requireRefused(t, "Bearer", "")
}

// TestScenario_DPOP_004_MissingProofHeaderRejected leaves the proof out.
//
// Spec: RFC 9449 §7.1.
func TestScenario_DPOP_004_MissingProofHeaderRejected(t *testing.T) {
	t.Parallel()
	f := newBoundUserinfo(t)
	f.requireRefused(t, "DPoP", "")
}

// TestScenario_DPOP_005_TokenInFormBodyRejected sends the token in the body,
// beside a proof that would be good in the header.
//
// Spec: RFC 9449 §7.1.
func TestScenario_DPOP_005_TokenInFormBodyRejected(t *testing.T) {
	t.Parallel()
	f := newBoundUserinfo(t)
	f.requireRefused(t, "", f.proof(t, f.key, http.MethodPost, f.ath()))
}

// TestScenario_DPOP_018_JktVerificationAtResource proves possession of
// another key.
//
// Spec: RFC 9449 §7.1.
func TestScenario_DPOP_018_JktVerificationAtResource(t *testing.T) {
	t.Parallel()
	f := newBoundUserinfo(t)
	f.requireRefused(t, "DPoP", f.proof(t, newDPoPKey(t), http.MethodGet, f.ath()))
}

// TestScenario_DPOP_019_JktVerificationFailsUnderBearer sends a valid proof
// beside the Bearer scheme.
//
// Spec: RFC 9449 §7.1.
func TestScenario_DPOP_019_JktVerificationFailsUnderBearer(t *testing.T) {
	t.Parallel()
	f := newBoundUserinfo(t)
	f.requireRefused(t, "Bearer", f.proof(t, f.key, http.MethodGet, f.ath()))
}

// TestScenario_DPOP_020_AthClaimMismatchRejected binds the proof to another
// token.
//
// Spec: RFC 9449 §4.3.
func TestScenario_DPOP_020_AthClaimMismatchRejected(t *testing.T) {
	t.Parallel()
	f := newBoundUserinfo(t)
	other := sha256.Sum256([]byte("another token"))
	f.requireRefused(t, "DPoP", f.proof(t, f.key, http.MethodGet, base64.RawURLEncoding.EncodeToString(other[:])))
}

// TestScenario_DPOP_021_AthClaimRequiredAtResource leaves ath out.
//
// Spec: RFC 9449 §4.3.
func TestScenario_DPOP_021_AthClaimRequiredAtResource(t *testing.T) {
	t.Parallel()
	f := newBoundUserinfo(t)
	f.requireRefused(t, "DPoP", f.proof(t, f.key, http.MethodGet, ""))
}
