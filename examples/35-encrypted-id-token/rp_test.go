//go:build example

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"
)

const (
	testIssuer = "http://op.example"
	testClient = "demo-rp"
)

func newTestRP(t *testing.T) (*rp, *ecdsa.PrivateKey) {
	t.Helper()
	sigKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	encKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate encryption key: %v", err)
	}
	return &rp{
		opts: rpOptions{
			Issuer:      testIssuer,
			ClientID:    testClient,
			RedirectURL: "http://rp.example/callback",
			EncPrivate:  encKey,
		},
		endpoints: discoveryDoc{AuthEndpoint: testIssuer + "/authorize", IssParameterSupported: true},
		opSigJWKS: &josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{Key: &sigKey.PublicKey, KeyID: "k1"}}},
		pending:   make(map[string]pendingState),
	}, sigKey
}

func nestedToken(t *testing.T, r *rp, sigKey *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: sigKey},
		(&josev4.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	inner, err := signed.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize JWS: %v", err)
	}
	encrypter, err := josev4.NewEncrypter(josev4.A256GCM,
		josev4.Recipient{Algorithm: josev4.RSA_OAEP_256, Key: &r.opts.EncPrivate.PublicKey}, nil)
	if err != nil {
		t.Fatalf("new encrypter: %v", err)
	}
	object, err := encrypter.Encrypt([]byte(inner))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	out, err := object.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize JWE: %v", err)
	}
	return out
}

func TestDecryptAndVerifyChecksAudienceAndExpiry(t *testing.T) {
	t.Parallel()

	r, sigKey := newTestRP(t)
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-time.Hour).Unix()
	cases := map[string]struct {
		claims map[string]any
		ok     bool
	}{
		"valid":            {map[string]any{"iss": testIssuer, "aud": testClient, "exp": future}, true},
		"foreign audience": {map[string]any{"iss": testIssuer, "aud": "someone-else", "exp": future}, false},
		"expired":          {map[string]any{"iss": testIssuer, "aud": testClient, "exp": past}, false},
		"no exp":           {map[string]any{"iss": testIssuer, "aud": testClient}, false},
	}
	for name, tc := range cases {
		_, err := r.decryptAndVerify(nestedToken(t, r, sigKey, tc.claims))
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%t", name, err, tc.ok)
		}
	}
}

// TestCallbackChecksIssuerAndBrowser pins the two checks made before the
// pending flow is consumed.
func TestCallbackChecksIssuerAndBrowser(t *testing.T) {
	t.Parallel()

	r, _ := newTestRP(t)
	login := httptest.NewRecorder()
	r.login(login, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/login", nil))
	loc, err := url.Parse(login.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	state := loc.Query().Get("state")
	cookies := login.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("/login set %d cookies, want 1", len(cookies))
	}

	run := func(iss string, cookie *http.Cookie) *httptest.ResponseRecorder {
		q := url.Values{"state": {state}, "code": {"code-1"}}
		if iss != "" {
			q.Set("iss", iss)
		}
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/callback?"+q.Encode(), nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		r.callback(rec, req)
		return rec
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"foreign iss": run("https://attacker.example", cookies[0]),
		"absent iss":  run("", cookies[0]),
	} {
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "iss") {
			t.Errorf("%s: status = %d, body = %q", name, rec.Code, rec.Body.String())
		}
	}
	if rec := run(testIssuer, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "this browser") {
		t.Errorf("no cookie: status = %d, body = %q", rec.Code, rec.Body.String())
	}
	if _, ok := r.pending[state]; !ok {
		t.Fatal("a refused callback consumed the pending flow")
	}
}
