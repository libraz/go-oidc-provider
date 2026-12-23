package op_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

// TestWithProfile_FAPICIBAKeepsPKCEOnCodeFlow pins that declaring FAPI-CIBA
// on an OP that also serves the code flow does not relax the PKCE mandate an
// undeclared profile carries: a confidential client that omits
// code_challenge is refused, and the same request with one proceeds.
func TestWithProfile_FAPICIBAKeepsPKCEOnCodeFlow(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	tk := testkit.NewProvider(t, testkit.WithClock(fakeClock{now: now}), testkit.WithOptions(
		op.WithCIBAGrant(op.CIBAGrant{HintResolver: stubCIBAHintResolver{}}),
		op.WithProfile(profile.FAPICIBA),
		op.WithFeature(feature.DPoP),
		op.WithDPoPNonceSource(stubDPoPNonceSource{}),
	))
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	const kid = "rp-pkce-kid"
	jwks, err := json.Marshal(josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &priv.PublicKey, KeyID: kid, Algorithm: string(josev4.ES256), Use: "sig",
	}}})
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	const redirect = "https://rp.test.invalid/callback"
	rp := tk.RegisterClient(t, testkit.ClientFixture{ //nolint:gosec // G101: names an auth method, holds no credential.
		ID:                      "rp-confidential",
		TokenEndpointAuthMethod: "private_key_jwt",
		RedirectURIs:            []string{redirect},
		Scopes:                  []string{"openid"},
		JWKs:                    jwks,
	})
	signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: priv},
		(&josev4.SignerOptions{}).WithHeader("kid", kid))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	for _, tc := range []struct {
		name      string
		challenge string
		wantError string
	}{
		{"without-code-challenge", "", "invalid_request"},
		{"with-code-challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			claims := map[string]any{
				"iss": rp.ID, "aud": tk.Issuer, "client_id": rp.ID,
				"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
				"jti":           tc.name,
				"response_type": "code", "redirect_uri": redirect, "scope": "openid",
				"state": "s", "nonce": "n",
			}
			if tc.challenge != "" {
				claims["code_challenge"] = tc.challenge
				claims["code_challenge_method"] = "S256"
			}
			payload, err := json.Marshal(claims)
			if err != nil {
				t.Fatalf("marshal claims: %v", err)
			}
			jws, err := signer.Sign(payload)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			raw, err := jws.CompactSerialize()
			if err != nil {
				t.Fatalf("CompactSerialize: %v", err)
			}
			q := url.Values{
				"client_id": {rp.ID}, "response_type": {"code"}, "scope": {"openid"}, "request": {raw},
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
				tk.Server.URL+"/oidc/auth?"+q.Encode(), http.NoBody)
			if err != nil {
				t.Fatalf("NewRequestWithContext: %v", err)
			}
			resp, err := tk.HTTPClient(nil).Do(req)
			if err != nil {
				t.Fatalf("GET /authorize: %v", err)
			}
			_ = resp.Body.Close()
			loc, err := url.Parse(resp.Header.Get("Location"))
			if err != nil {
				t.Fatalf("parse Location: %v", err)
			}
			if resp.StatusCode < 300 || resp.StatusCode >= 400 {
				t.Fatalf("status=%d want a redirect", resp.StatusCode)
			}
			if got := loc.Query().Get("error"); got != tc.wantError {
				t.Errorf("Location=%s: error=%q, want %q", loc, got, tc.wantError)
			}
		})
	}
}

// TestWithProfile_FAPICIBAWithoutCodeFlow is the control: an OP that serves
// CIBA without authorization_code still constructs and mounts no /authorize
// for the PKCE mandate to apply to.
func TestWithProfile_FAPICIBAWithoutCodeFlow(t *testing.T) {
	t.Parallel()

	tk := testkit.NewProvider(t, testkit.WithOptions(
		op.WithGrants(grant.ClientCredentials),
		op.WithCIBAGrant(op.CIBAGrant{HintResolver: stubCIBAHintResolver{}}),
		op.WithProfile(profile.FAPICIBA),
		op.WithFeature(feature.DPoP),
		op.WithDPoPNonceSource(stubDPoPNonceSource{}),
	))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tk.Server.URL+"/oidc/auth", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("GET /authorize: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d want 404", resp.StatusCode)
	}
}
