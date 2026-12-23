package scenarios_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/audit"
	"github.com/libraz/go-oidc-provider/op/feature"
)

// requestObjectClient gives the fixture's client a signing key and returns a
// function that signs a request object with a fresh jti.
func requestObjectClient(t *testing.T, f *serverErrorFixture) func() string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub := josev4.JSONWebKey{Key: &priv.PublicKey, KeyID: "ro", Algorithm: string(josev4.ES256), Use: "sig"}
	updated := *f.client
	if updated.JWKs, err = json.Marshal(josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{pub}}); err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if err := f.tk.Store.UpdateClient(t.Context(), &updated); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	key := josev4.SigningKey{Algorithm: josev4.ES256, Key: josev4.JSONWebKey{Key: priv, KeyID: "ro", Algorithm: string(josev4.ES256), Use: "sig"}}
	return func() string {
		now := time.Now()
		return signWithJOSE(t, key, map[string]any{
			"iss": f.client.ID, "client_id": f.client.ID, "aud": f.tk.Issuer, "jti": freshJARScenarioJTI(),
			"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			"scope": "openid", "login_hint": cibaKnownLoginHint,
			"response_type": "code", "redirect_uri": "https://rp.example/cb", "state": "s", "nonce": "n",
			"code_challenge": jarPKCEChallenge, "code_challenge_method": "S256",
		})
	}
}

// TestServerErrorEvent_ReplayStore fails the replay mark of a valid request
// object and of a valid DPoP proof. Neither is the client's mistake, and
// neither is used up: the same credential is accepted once the store answers.
func TestServerErrorEvent_ReplayStore(t *testing.T) {
	t.Parallel()

	endpoints := []struct {
		path, endpoint string
		accepted       int
	}{
		{"/par", "par", http.StatusCreated},
		{"/bc-authorize", "backchannel_authentication", http.StatusOK},
	}
	credentials := []struct {
		name, stage, body string
		request           func(t *testing.T, f *serverErrorFixture, path string, sign func() string) (url.Values, http.Header)
	}{
		{
			name: "request object", stage: "request_object_check",
			body: `{"error":"server_error","error_description":"request object could not be checked"}`,
			request: func(_ *testing.T, _ *serverErrorFixture, _ string, sign func() string) (url.Values, http.Header) {
				return url.Values{"request": {sign()}}, nil
			},
		},
		{
			name: "dpop proof", stage: "dpop_proof_check", body: `{"error":"server_error"}`,
			request: func(t *testing.T, f *serverErrorFixture, path string, _ func() string) (url.Values, http.Header) {
				t.Helper()
				proof := makeDPoPProof(t, newDPoPKey(t), dpopProofOpts{htu: f.tk.Issuer + "/oidc" + path, iat: time.Now()})
				return url.Values{
					"scope": {"openid"}, "login_hint": {cibaKnownLoginHint},
					"response_type": {"code"}, "redirect_uri": {"https://rp.example/cb"}, "state": {"s"}, "nonce": {"n"},
					"code_challenge": {jarPKCEChallenge}, "code_challenge_method": {"S256"},
				}, http.Header{"Dpop": {proof}}
			},
		},
	}
	for _, ep := range endpoints {
		for _, cred := range credentials {
			t.Run(ep.endpoint+"/"+cred.name, func(t *testing.T) {
				t.Parallel()

				f := newServerErrorFixture(t,
					op.WithFeature(feature.JAR), op.WithFeature(feature.PAR), op.WithFeature(feature.DPoP),
					op.WithCIBAGrant(op.CIBAGrant{HintResolver: cibaHintResolver{}}),
				)
				form, header := cred.request(t, f, ep.path, requestObjectClient(t, f))

				f.faults.arm("jti.mark", errors.New(storeFaultText))
				failed := f.post(t, ep.path, form, header.Clone())
				defer failed.Body.Close()
				requireWire(t, failed, http.StatusInternalServerError, cred.body)
				requireServerErrorEvent(t, f.events, ep.endpoint, cred.stage, f.client.ID, true)
				if n := len(f.events.EventsByName(string(audit.CIBAAuthorizationRejected))); n != 0 {
					t.Errorf("%d rejection events for a request the OP could not check, want 0", n)
				}

				f.faults.arm("", nil)
				resp := f.post(t, ep.path, form, header)
				defer resp.Body.Close()
				if resp.StatusCode != ep.accepted {
					t.Errorf("the same request after the fault: status %d, want %d", resp.StatusCode, ep.accepted)
				}
			})
		}
	}
}
