//go:build example

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// TestFinishLoginValidatesTheResponse pins the client-side checks on the
// authorization response, the ID token and the userinfo sub.
func TestFinishLoginValidatesTheResponse(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}

	cases := map[string]struct {
		nonce, aud, userinfoSub, tokenIss string
		ttl                               time.Duration
		omitIss, ok                       bool
	}{
		"valid":            {nonce: "n", aud: clientID, userinfoSub: "u", ttl: time.Hour, ok: true},
		"missing iss":      {nonce: "n", aud: clientID, userinfoSub: "u", ttl: time.Hour, omitIss: true},
		"foreign nonce":    {nonce: "other", aud: clientID, userinfoSub: "u", ttl: time.Hour},
		"foreign audience": {nonce: "n", aud: "other", userinfoSub: "u", ttl: time.Hour},
		"foreign issuer":   {nonce: "n", aud: clientID, userinfoSub: "u", tokenIss: "https://other.example", ttl: time.Hour},
		"expired":          {nonce: "n", aud: clientID, userinfoSub: "u", ttl: -time.Hour},
		"userinfo sub":     {nonce: "n", aud: clientID, userinfoSub: "someone-else", ttl: time.Hour},
	}
	for name, tc := range cases {
		mux := http.NewServeMux()
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		if tc.tokenIss == "" {
			tc.tokenIss = srv.URL
		}
		idToken, err := jwt.Signed(signer).Claims(jwt.Claims{
			Issuer:   tc.tokenIss,
			Subject:  "u",
			Audience: jwt.Audience{tc.aud},
			Expiry:   jwt.NewNumericDate(time.Now().Add(tc.ttl)),
		}).Claims(map[string]any{"nonce": tc.nonce}).Serialize()
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1"}}})
		})
		mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "at", "id_token": idToken})
		})
		mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{"sub": tc.userinfoSub})
		})
		meta := &opMetadata{
			Issuer:                srv.URL,
			TokenEndpoint:         srv.URL + "/token",
			UserinfoEndpoint:      srv.URL + "/userinfo",
			JWKSURI:               srv.URL + "/jwks",
			IssParameterSupported: true,
		}
		q := url.Values{"state": {"s"}, "code": {"c"}}
		if !tc.omitIss {
			q.Set("iss", srv.URL)
		}
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/callback?"+q.Encode(), nil)

		_, err = finishLogin(req, meta, "http://127.0.0.1/callback", "s", "n", "v")
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%t", name, err, tc.ok)
		}
	}
}
