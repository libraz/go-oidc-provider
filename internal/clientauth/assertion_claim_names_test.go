package clientauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libraz/go-oidc-provider/internal/clientauth"
	"github.com/libraz/go-oidc-provider/op/storeadapter/inmem"
)

// TestAssertion_ClaimNamesAreExact: claim names are case-sensitive (RFC 7519
// §4), for the lookup that chooses the client as for the verification.
func TestAssertion_ClaimNamesAreExact(t *testing.T) {
	t.Parallel()

	const (
		clientID = "rp-exact"
		keyID    = "rp-exact-key"
		tokenAud = "https://op.test/oidc/token" //nolint:gosec // not a credential.
	)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 4, 26, 12, 0, 0, 0, time.UTC)
	st := inmem.New(inmem.WithClock(fixedClock{now: now}))
	registerAssertionClient(t, st, clientID, keyID, &key.PublicKey)
	resolver, err := clientauth.NewStoreJWKSResolver(st.Clients())
	if err != nil {
		t.Fatalf("NewStoreJWKSResolver: %v", err)
	}
	v := &clientauth.PrivateKeyJWTVerifier{
		Resolver: resolver, JTIStore: st.ConsumedJTIs(), Audience: tokenAud, Clock: fixedClock{now: now}.Now,
	}

	for _, tc := range []struct {
		name   string
		claims map[string]any
		ok     bool
	}{
		{"variants name another client", map[string]any{
			"iss": clientID, "sub": clientID, "ISS": "victim", "SUB": "victim", "isſ": "victim", "ſub": "victim",
		}, true},
		{"only variants", map[string]any{"ISS": clientID, "SUB": clientID}, false},
		{"variant beside a foreign iss", map[string]any{"iss": "victim", "sub": "victim", "isſ": clientID, "ſub": clientID}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.claims["aud"], tc.claims["jti"] = tokenAud, tc.name
			tc.claims["exp"] = now.Add(time.Minute).Unix()
			assertion := signAssertion(t, key, keyID, tc.claims)
			form := url.Values{
				"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
				"client_assertion":      {assertion},
			}
			r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, tokenAud, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			creds, err := clientauth.Parse(r)
			chosen := err == nil && creds.ClientID == clientID
			if chosen != tc.ok {
				t.Errorf("Parse = %+v, %v; want %s chosen: %v", creds, err, clientID, tc.ok)
			}
			if err := v.Verify(context.Background(), clientID, assertion); (err == nil) != tc.ok {
				t.Errorf("Verify = %v, want accepted: %v", err, tc.ok)
			}
		})
	}
}

// TestParse_AssertionWithARepeatedClaimNamesNoClient: two readings of a
// repeated member could each pick a different client.
func TestParse_AssertionWithARepeatedClaimNamesNoClient(t *testing.T) {
	t.Parallel()
	b64 := base64.RawURLEncoding.EncodeToString
	form := url.Values{
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion": {b64([]byte(`{"alg":"ES256"}`)) + "." +
			b64([]byte(`{"iss":"rp-1","sub":"rp-1","iss":"rp-2"}`)) + "." + b64([]byte("sig"))},
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://op.test/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if creds, err := clientauth.Parse(r); err == nil && creds.ClientID != "" {
		t.Errorf("Parse chose client %q", creds.ClientID)
	}
}
