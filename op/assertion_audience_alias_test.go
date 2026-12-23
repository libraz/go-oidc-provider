package op_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"

	"github.com/libraz/go-oidc-provider/op"
	"github.com/libraz/go-oidc-provider/op/feature"
	"github.com/libraz/go-oidc-provider/op/grant"
	"github.com/libraz/go-oidc-provider/op/profile"
	"github.com/libraz/go-oidc-provider/op/store"
	"github.com/libraz/go-oidc-provider/op/testkit"
)

const (
	aliasTokenURL       = "https://mtls.op.testkit.invalid/oidc/token" //nolint:gosec // endpoint URL, not a credential.
	aliasPARURL         = "https://mtls.op.testkit.invalid/oidc/par"
	aliasBackchannelURL = "https://mtls.op.testkit.invalid/oidc/bc-authorize"
	aliasIntrospectURL  = "https://mtls.op.testkit.invalid/oidc/introspect"
	aliasRevokeURL      = "https://mtls.op.testkit.invalid/oidc/revoke"
	aliasDeviceURL      = "https://mtls.op.testkit.invalid/oidc/device_authorization"
	aliasClientID       = "rp-alias"
	aliasIssuer         = "https://assertions.testkit.invalid"
	aliasCallback       = "https://rp.testkit.invalid/callback"
)

// aliasedOP is an OP with one private_key_jwt client, which also signs as the
// trusted jwt-bearer issuer.
type aliasedOP struct {
	tk  *testkit.Provider
	key *ecdsa.PrivateKey
	now time.Time
}

func newAliasedOP(t *testing.T, aliases map[string]string, opts ...op.Option) *aliasedOP {
	t.Helper()
	f := &aliasedOP{key: mustECDSA(t, elliptic.P256()), now: time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)}
	jwks, err := json.Marshal(josev4.JSONWebKeySet{Keys: []josev4.JSONWebKey{{
		Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig",
	}}})
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	opts = append(opts,
		op.WithFeature(feature.MTLS),
		op.WithFeature(feature.PAR),
		op.WithDiscoveryMetadata(op.DiscoveryMetadata{MTLSEndpointAliases: aliases}),
		op.WithJWTBearerGrant(op.JWTBearerGrant{
			Issuers: []op.AssertionIssuer{{
				Issuer: aliasIssuer, JWKS: jwks, AllowedClients: []string{aliasClientID}, Profile: op.AssertionProfileJWT,
			}},
			ResolveSubject: func(_ context.Context, a op.AssertionSubject) (string, error) { return a.Subject, nil },
		}),
	)
	f.tk = testkit.NewProvider(t, testkit.WithClock(fakeClock{now: f.now}), testkit.WithOptions(opts...))
	f.tk.RegisterClient(t, testkit.ClientFixture{ //nolint:gosec // test fixture: an auth method name, not a credential.
		ID:                      aliasClientID,
		JWKs:                    jwks,
		TokenEndpointAuthMethod: "private_key_jwt",
		RedirectURIs:            []string{aliasCallback},
		GrantTypes: []string{
			"authorization_code", jbBearerGrant, "urn:openid:params:grant-type:ciba", grant.DeviceCode.String(),
		},
		Scopes: []string{"openid", "profile"},
	})
	f.tk.Store.PutUser(context.Background(), &store.User{Subject: "alice"})
	return f
}

// assertion signs a JWT for aud.
func (f *aliasedOP) assertion(t *testing.T, iss, sub, aud string) string {
	t.Helper()
	signer, err := josev4.NewSigner(josev4.SigningKey{Algorithm: josev4.ES256, Key: f.key},
		(&josev4.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	payload, err := json.Marshal(map[string]any{
		"iss": iss, "sub": sub, "aud": aud, "jti": rand.Text(),
		"iat": f.now.Unix(), "exp": f.now.Add(2 * time.Minute).Unix(),
	})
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
	return raw
}

// post sends form to path with a client assertion for aud and returns the
// OAuth error code, empty on success.
func (f *aliasedOP) post(t *testing.T, path, aud string, form url.Values) string {
	t.Helper()
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", f.assertion(t, aliasClientID, aliasClientID, aud))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.tk.Server.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := f.tk.HTTPClient(nil).Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &body); err != nil && len(raw) > 0 {
		t.Fatalf("POST %s: status=%d body=%s", path, resp.StatusCode, raw)
	}
	if (body.Error == "") != (resp.StatusCode < http.StatusBadRequest) {
		t.Fatalf("POST %s: status=%d body=%s", path, resp.StatusCode, raw)
	}
	return body.Error
}

func (f *aliasedOP) token(t *testing.T, aud string) string {
	t.Helper()
	return f.post(t, "/oidc/token", aud, url.Values{
		"grant_type": {"authorization_code"}, "code": {"never-issued"}, "redirect_uri": {aliasCallback},
	})
}

func (f *aliasedOP) par(t *testing.T, aud string) string {
	t.Helper()
	return f.post(t, "/oidc/par", aud, url.Values{
		"client_id": {aliasClientID}, "response_type": {"code"}, "redirect_uri": {aliasCallback}, "scope": {"openid"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
	})
}

func (f *aliasedOP) backchannel(t *testing.T, aud string) string {
	t.Helper()
	return f.post(t, "/oidc/bc-authorize", aud, url.Values{"scope": {"openid"}, "login_hint": {"alice"}})
}

func (f *aliasedOP) introspect(t *testing.T, aud string) string {
	t.Helper()
	return f.post(t, "/oidc/introspect", aud, url.Values{"token": {"unknown"}})
}

func (f *aliasedOP) revoke(t *testing.T, aud string) string {
	t.Helper()
	return f.post(t, "/oidc/revoke", aud, url.Values{"token": {"unknown"}})
}

func (f *aliasedOP) device(t *testing.T, aud string) string {
	t.Helper()
	return f.post(t, "/oidc/device_authorization", aud, url.Values{"scope": {"openid"}})
}

func (f *aliasedOP) jwtBearer(t *testing.T, aud string) string {
	t.Helper()
	return f.post(t, "/oidc/token", f.tk.Issuer, url.Values{
		"grant_type": {jbBearerGrant}, "assertion": {f.assertion(t, aliasIssuer, "alice", aud)}, "scope": {"profile"},
	})
}

// TestAssertionAudience_PublishedMTLSAlias pins which mtls_endpoint_aliases
// URLs name the OP in an assertion: an endpoint that accepts a URL accepts its
// published alias as well, an alias of an endpoint the main URL does not serve
// is refused, and so is the same URL when no alias is published. Introspection,
// revocation and device authorization accept the token endpoint's URL only.
func TestAssertionAudience_PublishedMTLSAlias(t *testing.T) {
	t.Parallel()

	published := map[string]string{
		"token_endpoint":                        aliasTokenURL,
		"pushed_authorization_request_endpoint": aliasPARURL,
		"backchannel_authentication_endpoint":   aliasBackchannelURL,
		"introspection_endpoint":                aliasIntrospectURL,
		"revocation_endpoint":                   aliasRevokeURL,
		"device_authorization_endpoint":         aliasDeviceURL,
	}
	type call func(*aliasedOP, *testing.T, string) string
	for _, tc := range []struct {
		name     string
		call     call
		aud      string
		accepted string // error code once the assertion is accepted
		refused  string
		alias    bool // accepted when the alias is published
	}{
		{"token endpoint, its alias", (*aliasedOP).token, aliasTokenURL, "invalid_grant", "invalid_client", true},
		{"token endpoint, PAR alias", (*aliasedOP).token, aliasPARURL, "invalid_grant", "invalid_client", false},
		{"PAR, its alias", (*aliasedOP).par, aliasPARURL, "", "invalid_client", true},
		{"PAR, token alias", (*aliasedOP).par, aliasTokenURL, "", "invalid_client", true},
		{"PAR, backchannel alias", (*aliasedOP).par, aliasBackchannelURL, "", "invalid_client", false},
		{"backchannel, its alias", (*aliasedOP).backchannel, aliasBackchannelURL, "", "invalid_client", true},
		{"backchannel, token alias", (*aliasedOP).backchannel, aliasTokenURL, "", "invalid_client", true},
		{"introspection, token alias", (*aliasedOP).introspect, aliasTokenURL, "", "invalid_client", true},
		{"introspection, its alias", (*aliasedOP).introspect, aliasIntrospectURL, "", "invalid_client", false},
		{"revocation, token alias", (*aliasedOP).revoke, aliasTokenURL, "", "invalid_client", true},
		{"revocation, its alias", (*aliasedOP).revoke, aliasRevokeURL, "", "invalid_client", false},
		{"device authorization, token alias", (*aliasedOP).device, aliasTokenURL, "", "invalid_client", true},
		{"device authorization, its alias", (*aliasedOP).device, aliasDeviceURL, "", "invalid_client", false},
		{"jwt-bearer grant, token alias", (*aliasedOP).jwtBearer, aliasTokenURL, "", "invalid_grant", true},
		{"jwt-bearer grant, PAR alias", (*aliasedOP).jwtBearer, aliasPARURL, "", "invalid_grant", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			endpoints := []op.Option{
				op.WithCIBAGrant(op.CIBAGrant{HintResolver: stubCIBAHintResolver{}}), op.WithDeviceCodeGrant(op.DeviceCodeGrant{}),
				op.WithFeature(feature.Introspect), op.WithFeature(feature.Revoke),
			}
			want := tc.refused
			if tc.alias {
				want = tc.accepted
			}
			f := newAliasedOP(t, published, endpoints...)
			if got := tc.call(f, t, tc.aud); got != want {
				t.Errorf("alias published: error=%q want %q", got, want)
			}
			if got := tc.call(f, t, f.tk.Issuer); got != tc.accepted {
				t.Errorf("issuer audience: error=%q want %q", got, tc.accepted)
			}
			if got := tc.call(newAliasedOP(t, nil, endpoints...), t, tc.aud); got != tc.refused {
				t.Errorf("alias not published: error=%q want %q", got, tc.refused)
			}
		})
	}
}

// TestAssertionAudience_FAPI2RefusesMTLSAlias keeps the FAPI 2.0 rule (Security
// Profile §5.3.2.1) unaffected by a published alias: the issuer alone names
// the OP in a client assertion.
func TestAssertionAudience_FAPI2RefusesMTLSAlias(t *testing.T) {
	t.Parallel()

	f := newAliasedOP(t, map[string]string{
		"token_endpoint": aliasTokenURL, "pushed_authorization_request_endpoint": aliasPARURL,
	}, op.WithProfile(profile.FAPI2Baseline), op.WithGrants(grant.AuthorizationCode))
	for name, got := range map[string]string{
		"token alias at the token endpoint": f.token(t, aliasTokenURL),
		"PAR alias at PAR":                  f.par(t, aliasPARURL),
		"token alias at PAR":                f.par(t, aliasTokenURL),
	} {
		if got != "invalid_client" {
			t.Errorf("%s: error=%q want invalid_client", name, got)
		}
	}
	if got := f.token(t, f.tk.Issuer); got == "invalid_client" {
		t.Error("issuer audience refused")
	}
}
