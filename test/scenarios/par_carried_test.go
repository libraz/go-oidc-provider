package scenarios_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/test/scenarios/internal/scenariokit"
)

// TestScenario_CL_81_ClaimsReevaluatedAtPARPickup pushes a claims request and
// follows it into the ID Token.
//
// Spec: RFC 9126 §4, OIDC Core 1.0 §5.5.
func TestScenario_CL_81_ClaimsReevaluatedAtPARPickup(t *testing.T) {
	t.Parallel()
	f := newPARPlainFixture(t)
	clSeedAlice(t, f.tk)
	form, pkce := f.happyForm()
	form.Set("scope", "openid")
	form.Set("claims", `{"id_token":{"email":{"essential":true}}}`)
	resp := f.post(t, form, f.client.ID, f.secret)
	defer resp.Body.Close()
	requestURI, _ := scenariokit.DecodeJSON(t, resp)["request_uri"].(string)
	flow := scenariokit.RunCodeFlow(t, f.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
		ClientID: f.client.ID, RedirectURI: f.client.RedirectURIs[0], PKCE: pkce,
		Extra: url.Values{"request_uri": {requestURI}},
	})
	tok := scenariokit.ExchangeCode(t, f.tk, scenariokit.ExchangeCodeRequest{
		Code: flow.Code, RedirectURI: f.client.RedirectURIs[0], Verifier: pkce.Verifier, ClientID: f.client.ID, ClientSecret: f.secret,
	})
	if tok.StatusCode != http.StatusOK {
		t.Fatalf("/token status = %d body = %v (callback error %q)", tok.StatusCode, tok.Raw, flow.Error)
	}
	if email := scenariokit.DecodeJWSClaims(t, tok.IDToken)["email"]; email == nil {
		t.Error("the ID Token has no email")
	}
}

// TestScenario_PAR_020_JARExpClampedToMaxTTL pushes a Request Object that
// lives far longer than a pushed request.
//
// Spec: RFC 9126 §2.2.
func TestScenario_PAR_020_JARExpClampedToMaxTTL(t *testing.T) {
	t.Parallel()
	f := newPARJARFixture(t)
	claims, _ := f.happyClaims()
	issued, ok := claims["iat"].(int64)
	if !ok {
		t.Fatalf("iat = %T, want int64", claims["iat"])
	}
	claims["exp"] = issued + int64(50*time.Minute/time.Second)
	resp := f.post(t, url.Values{"client_id": {f.client.ID}, "request": {f.signES256(t, claims)}})
	defer resp.Body.Close()
	body := scenariokit.DecodeJSON(t, resp)
	if resp.StatusCode != http.StatusCreated || body["expires_in"] != float64(60) {
		t.Errorf("status = %d, body = %v; want 201 with expires_in 60", resp.StatusCode, body)
	}
}

// TestScenario_DPOP_037_PARWithRequestObjectAutoBindsJkt pushes a signed
// Request Object with a proof and redeems the code with the same key and with
// another.
//
// Spec: RFC 9449 §10.1.
func TestScenario_DPOP_037_PARWithRequestObjectAutoBindsJkt(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		sameKey bool
		status  int
		err     any
	}{
		"same key":    {true, http.StatusOK, nil},
		"another key": {false, http.StatusBadRequest, "invalid_grant"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newDPoPFixture(t, op.WithFeature(feature.PAR), op.WithFeature(feature.JAR))
			signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			jwks, err := json.Marshal(josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{
				{Key: signer.Public(), KeyID: "k", Algorithm: "ES256", Use: "sig"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			client, err := f.tk.Store.GetClient(t.Context(), f.clientID)
			if err != nil {
				t.Fatal(err)
			}
			client.JWKs = jwks
			if err := f.tk.Store.UpdateClient(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			pkce, key := scenariokit.NewPKCEPair(""), newDPoPKey(t)
			object := signWithJOSE(t, josev4.SigningKey{Algorithm: josev4.ES256, Key: josev4.JSONWebKey{Key: signer, KeyID: "k"}}, map[string]any{
				"iss": f.clientID, "aud": f.tk.Issuer, "jti": "object",
				"iat": dpopAnchor.Unix(), "nbf": dpopAnchor.Unix(), "exp": dpopAnchor.Add(time.Minute).Unix(),
				"client_id": f.clientID, "response_type": "code", "redirect_uri": f.redirect, "scope": "openid",
				"state": "s", "nonce": "n", "code_challenge": pkce.Challenge, "code_challenge_method": pkce.Method,
			})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.tk.Server.URL+"/oidc/par",
				strings.NewReader(url.Values{"client_id": {f.clientID}, "request": {object}}.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("DPoP", makeDPoPProof(t, key, dpopProofOpts{htu: f.tk.Issuer + "/oidc/par", jti: "par"}))
			req.SetBasicAuth(f.clientID, f.secret)
			pushed, err := f.tk.HTTPClient(nil).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer pushed.Body.Close()
			requestURI, _ := scenariokit.DecodeJSON(t, pushed)["request_uri"].(string)
			flow := scenariokit.RunCodeFlow(t, f.tk, scenariokit.DefaultSubject, scenariokit.AuthorizeParams{
				ClientID: f.clientID, RedirectURI: f.redirect, PKCE: pkce, Extra: url.Values{"request_uri": {requestURI}},
			})
			if flow.Code == "" {
				t.Fatalf("/par status = %d, callback error = %q; want a code", pushed.StatusCode, flow.Error)
			}
			if !tc.sameKey {
				key = newDPoPKey(t)
			}
			resp := f.postToken(t, url.Values{
				"grant_type": {"authorization_code"}, "code": {flow.Code}, "redirect_uri": {f.redirect}, "code_verifier": {pkce.Verifier},
			}, makeDPoPProof(t, key, dpopProofOpts{htu: f.tokenHTU(), jti: "token"}))
			defer resp.Body.Close()
			if body := scenariokit.DecodeJSON(t, resp); resp.StatusCode != tc.status || body["error"] != tc.err {
				t.Errorf("/token = %d %v, want %d %v", resp.StatusCode, body["error"], tc.status, tc.err)
			}
		})
	}
}
